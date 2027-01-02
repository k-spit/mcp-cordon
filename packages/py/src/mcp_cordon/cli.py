"""Command-line interface for mcp-cordon (`wrap` stdio proxy and `check` secret scanner)."""

from __future__ import annotations

import codecs
import json
import math
import os
import re
import selectors
import signal
import subprocess
import sys
import threading
import unicodedata
from dataclasses import dataclass
from typing import Any, Callable, Sequence

from . import __version__ as VERSION
from .audit import (
    AUDIT_VERIFY_FAILED_EXIT_CODE,
    AUDIT_VERIFY_OK_EXIT_CODE,
    AuditLedgerSink,
    resolve_audit_hmac_key_from_env,
    verify_audit_ledger,
)
from .egress import parse_cidr
from .guard import create_message_guard
from .lanes import (
    MCP_CORDON_LANE_DENIED_EXIT_CODE,
    LaneCheckInput,
    LaneIsolationPolicyOptions,
    check_lane_isolation,
)
from .policy import ViolationDirection, create_blocked_jsonrpc_error
from .secrets import (
    SecretActionMode,
    SecretMatch,
    redact_text,
    redact_text_with_underscore_boundaries,
    scan_text,
)
from .skill_audit import (
    SKILL_AUDIT_FAILED_EXIT_CODE,
    SKILL_AUDIT_OK_EXIT_CODE,
    audit_skill_path,
)

DEFAULT_MAX_LINE_BYTES = 16 * 1024 * 1024  # 16 MiB
_MAX_PENDING_MIXED_BATCHES = 1000
_SAFE_CLI_OPTION_RE = re.compile(r"\A(?:-[a-z0-9]|--[a-z0-9][a-z0-9-]{0,39})\Z", re.IGNORECASE)
_SAFE_CLI_TOKEN_RE = re.compile(r"\A[a-z0-9_-]{1,32}\Z", re.IGNORECASE)


def _is_cli_control_or_invisible(ch: str) -> bool:
    cp = ord(ch)
    if 0x20 <= cp <= 0x7E:
        return False
    if cp <= 0x1F or cp == 0x7F or 0x80 <= cp <= 0x9F:
        return True
    if (
        cp
        in (
            0x00AD,
            0x034F,
            0x061C,
            0x115F,
            0x1160,
            0x17B4,
            0x17B5,
            0x2800,
            0xFEFF,
        )
        or 0x180B <= cp <= 0x180F
        or 0x200B <= cp <= 0x200F
        or 0x202A <= cp <= 0x202E
        or 0x2060 <= cp <= 0x206F
        or 0xFE00 <= cp <= 0xFE0F
        or 0xFFF9 <= cp <= 0xFFFB
        or 0xE0000 <= cp <= 0xE007F
        or 0xE0100 <= cp <= 0xE01EF
    ):
        return True
    return unicodedata.category(ch) == "Cf"


def _sanitize_cli_error_message(raw: str) -> str:
    cleaned = "".join(ch for ch in raw if not _is_cli_control_or_invisible(ch))
    return redact_text_with_underscore_boundaries(cleaned).text


def _sanitize_cli_arg_for_error(raw: str, kind: str) -> str:
    placeholder = (
        "<invalid-option>"
        if kind == "option"
        else ("<invalid-command>" if kind == "command" else "<unexpected-arg>")
    )
    if not isinstance(raw, str) or not raw or len(raw) > 256:
        return placeholder
    if kind == "option":
        eq_idx = raw.find("=")
        head = raw[:eq_idx] if eq_idx != -1 else raw
        if (
            _SAFE_CLI_OPTION_RE.match(head) is not None
            and redact_text_with_underscore_boundaries(head).text == head
        ):
            return head
        return placeholder
    if (
        _SAFE_CLI_TOKEN_RE.match(raw) is not None
        and redact_text_with_underscore_boundaries(raw).text == raw
    ):
        return raw
    return placeholder


def _print_help() -> None:
    help_text = f"""mcp-cordon v{VERSION} - Fail-closed security middleware & stdio guard for MCP servers

Usage:
  mcp-cordon wrap [options] -- <command> [args...]
  mcp-cordon check [options] [--] [file | -]
  mcp-cordon check-lane --sink <name> [options]
  mcp-cordon verify-audit [--hmac-key-env <ENV_VAR>] [--json] <ledger.jsonl>
  mcp-cordon skill-audit <path> [--strict] [--json] [--allow-domain <domain>] [--max-bytes <n>] [--max-files <n>]

Wrap options:
  --mode <redact|block|audit>     Secret handling mode (default: redact)
  --allow-root <dir>              Allowed filesystem root (repeatable)
  --deny-glob <glob>              Additional denied path glob (repeatable)
  --exclude-project <name>        Exclude exact project path segment (repeatable)
  --allow-tool <glob>             Allow tool name/glob (repeatable)
  --deny-tool <glob>              Deny tool name/glob (repeatable; overrides allow)
  --allow-domain <domain>         Allow outbound URL domain/pattern (repeatable; enables deny-by-default egress)
  --block-host <host>             Block outbound URL host/pattern (repeatable; requires --allow-domain or config allowedDomains to permit URLs)
  --block-cidr <cidr>             Block outbound IPv4/IPv6 CIDR range (repeatable; requires --allow-domain or config allowedDomains to permit URLs)
  --frame-untrusted               Wrap outbound tool/resource text in untrusted data envelopes
  --trusted-tool <glob>           Exempt matching tool name/glob when untrusted framing/blocking is enabled (repeatable)
  --block-high-injection          Block outbound responses with high-risk prompt injection (-32001) and frame lower-risk output
  --max-response-bytes <n>        Cap outbound result payload size in UTF-8 bytes
  --max-line-bytes <n>            Cap NDJSON line buffer in UTF-8 bytes (default: {DEFAULT_MAX_LINE_BYTES})
  --on-oversize <truncate|block>  Oversize response action (default: truncate)
  --sink <name>                   Target sink identifier for fail-closed lane isolation
  --lane-policy <file>            Immutable lane policy JSON/YAML file
  --stack-yaml <file>             External lane/repo inventory YAML/JSON file
  --restricted-sink <name>        Restricted sink identifier (repeatable)
  --deny-lane-root <dir>          Immutable denied lane root prefix (repeatable)
  --deny-lane <name>              Immutable denied lane name (repeatable)
  --allow-lane-root <dir>         Explicitly allowed lane root prefix (repeatable)
  --allow-lane <name>             Explicitly allowed lane name (repeatable)
  --deny-remote <pattern>         Immutable denied git remote URL/glob (repeatable)
  --allow-remote <pattern>        Explicitly allowed git remote URL/glob (repeatable)
  --audit-log <path>              Append tamper-evident zero-echo JSONL audit records (0600)
  --audit-hmac-key-env <ENV_VAR>  Sign audit records with HMAC-SHA256 key from <ENV_VAR>
  --config <file.json>            Load GuardOptions from a JSON config file

Check options:
  --redact                        Print redacted text to stdout and exit 0 (mutually exclusive with --json)
  --json                          Emit machine-readable JSON findings (never raw secrets)
  --config <file.json>            Load secret rule options from a JSON config file

Check-lane options:
  --sink <name>                   Target sink identifier (required)
  --path <path>                   Candidate path or file:// URI to validate (repeatable)
  --cwd <dir>                     Working directory context
  --repo-path <dir>               Repository root path context (alias: --repo)
  --lane <name>                   Explicit lane label to validate
  --policy <file>                 Immutable lane policy JSON/YAML file
  --stack-yaml <file>             External lane/repo inventory YAML/JSON file (alias: --stack-config)
  --restricted-sink <name>        Restricted sink identifier (repeatable)
  --deny-root <dir>               Immutable denied lane root prefix (repeatable; alias: --deny-lane-root)
  --deny-lane <name>              Immutable denied lane name (repeatable)
  --allow-root <dir>              Explicitly allowed lane root prefix (repeatable; alias: --allow-lane-root)
  --allow-lane <name>             Explicitly allowed lane name (repeatable)
  --deny-remote <pattern>         Immutable denied git remote URL/glob (repeatable)
  --allow-remote <pattern>        Explicitly allowed git remote URL/glob (repeatable)
  --payload <json|text>           Inline JSON or text payload to scan for embedded paths
  --payload-file <file|->         Read JSON or text payload from file or stdin (-)
  --no-env                        Ignore MCP_CORDON_* environment variables
  --json                          Emit structured JSON result (exit 0 on ALLOW, exit {MCP_CORDON_LANE_DENIED_EXIT_CODE} on DENY)

Verify-audit options:
  --hmac-key-env <ENV_VAR>        Verify HMAC-SHA256 record signatures using key from <ENV_VAR>
  --allow-empty                   Treat a 0-byte empty ledger file as intact (0 records)
  --json                          Emit machine-readable JSON verification report (exit 0 intact, exit 1 tampered/truncated/bad-HMAC, exit 2 usage/IO error)

Skill-audit options:
  --strict                        Fail on any finding (including low/medium warnings)
  --allow-domain <domain>         Caller-approved outbound HTTPS domain/pattern (repeatable)
  --max-bytes <n>                 Maximum bytes scanned per individual file
  --max-files <n>                 Maximum number of files scanned in a directory
  --json                          Emit JSON report (exit 0 pass, exit 1 findings, exit 2 error)

General options:
  -h, --help                      Show this help message
  -v, --version                   Show version
"""
    sys.stdout.write(help_text)
    sys.stdout.flush()


def _load_config_file(config_path: str) -> dict[str, Any]:
    with open(config_path, encoding="utf-8") as fh:
        parsed = json.load(fh)
    if not isinstance(parsed, dict):
        raise ValueError(
            f"Invalid config JSON in {config_path}: expected an object."
        )
    return parsed


def _enrich_matches_with_line_col(
    text: str, matches: Sequence[SecretMatch]
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    cursor = 0
    line = 1
    last_newline = -1

    for m in matches:
        target = min(m.start, len(text))
        while cursor < target:
            if text[cursor] == "\n":
                line += 1
                last_newline = cursor
            cursor += 1
        out.append(
            {
                "ruleId": m.rule_id,
                "category": m.category,
                "confidence": m.confidence,
                "start": m.start,
                "end": m.end,
                "line": line,
                "column": m.start - last_newline,
            }
        )
    return out


def _parse_strict_positive_int(raw: str, flag_name: str) -> int:
    if not re.fullmatch(r"\d+", raw):
        raise ValueError(f"Invalid {flag_name}: expected a positive integer.")
    val = int(raw)
    if val <= 0:
        raise ValueError(f"Invalid {flag_name}: expected a positive integer.")
    return val


def _split_long_flag(arg: str) -> tuple[str, str | None]:
    if arg.startswith("--") and "=" in arg:
        flag, inline_val = arg.split("=", 1)
        return flag, inline_val
    return arg, None


def _consume_option_value(
    argv: Sequence[str], index: int, flag: str, inline_value: str | None
) -> tuple[str, int]:
    if inline_value is not None:
        return inline_value, index
    if index + 1 >= len(argv):
        raise ValueError(f"Missing value for {flag}")
    return argv[index + 1], index + 1


@dataclass(frozen=True)
class _ParsedWrapArgs:
    help: bool
    options: dict[str, Any] | None = None
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES
    audit_log_path: str | None = None
    audit_hmac_key_env: str | None = None
    command: str = ""
    command_args: tuple[str, ...] = ()


def _parse_wrap_args(argv: Sequence[str]) -> _ParsedWrapArgs:
    try:
        sep_idx = list(argv).index("--")
    except ValueError:
        sep_idx = -1

    flag_args = argv if sep_idx == -1 else argv[:sep_idx]
    cmd_part = () if sep_idx == -1 else tuple(argv[sep_idx + 1 :])

    config_path: str | None = None
    mode: SecretActionMode | None = None
    allow_roots: list[str] = []
    deny_globs: list[str] = []
    exclude_projects: list[str] = []
    allow_tools: list[str] = []
    deny_tools: list[str] = []
    allow_domains: list[str] = []
    block_hosts: list[str] = []
    block_cidrs: list[str] = []
    frame_untrusted = False
    trusted_tools: list[str] = []
    block_high_injection = False
    max_response_bytes: int | None = None
    max_line_bytes = DEFAULT_MAX_LINE_BYTES
    on_oversize: str | None = None
    lane_sink: str | None = None
    lane_policy_file_path: str | None = None
    stack_config_path: str | None = None
    restricted_sinks: list[str] = []
    deny_lane_roots: list[str] = []
    deny_lanes: list[str] = []
    allow_lane_roots: list[str] = []
    allow_lanes: list[str] = []
    deny_remotes: list[str] = []
    allow_remotes: list[str] = []
    audit_log_path: str | None = None
    audit_hmac_key_env: str | None = None

    i = 0
    while i < len(flag_args):
        raw_arg = flag_args[i]
        flag, inline_val = _split_long_flag(raw_arg)

        if flag == "--config":
            config_path, i = _consume_option_value(flag_args, i, flag, inline_val)
        elif flag == "--mode":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            if val not in ("redact", "block", "audit"):
                raise ValueError(
                    f'Invalid --mode "{val}". Expected redact, block, or audit.'
                )
            mode = val  # type: ignore[assignment]
        elif flag == "--allow-root":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            allow_roots.append(val)
        elif flag == "--deny-glob":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            deny_globs.append(val)
        elif flag == "--exclude-project":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            exclude_projects.append(val)
        elif flag == "--allow-tool":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            allow_tools.append(val)
        elif flag == "--deny-tool":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            deny_tools.append(val)
        elif flag == "--allow-domain":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            allow_domains.append(val)
        elif flag == "--block-host":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            block_hosts.append(val)
        elif flag == "--block-cidr":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            parse_cidr(val)
            block_cidrs.append(val)
        elif flag == "--frame-untrusted":
            if inline_val is not None:
                raise ValueError(f"Option {flag} does not accept a value.")
            frame_untrusted = True
        elif flag == "--trusted-tool":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            trusted_tools.append(val)
        elif flag == "--block-high-injection":
            if inline_val is not None:
                raise ValueError(f"Option {flag} does not accept a value.")
            block_high_injection = True
        elif flag == "--max-response-bytes":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            max_response_bytes = _parse_strict_positive_int(val, "--max-response-bytes")
        elif flag == "--max-line-bytes":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            max_line_bytes = _parse_strict_positive_int(val, "--max-line-bytes")
        elif flag == "--on-oversize":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            if val not in ("truncate", "block"):
                raise ValueError(
                    f'Invalid --on-oversize "{val}". Expected truncate or block.'
                )
            on_oversize = val
        elif flag == "--sink":
            lane_sink, i = _consume_option_value(flag_args, i, flag, inline_val)
        elif flag == "--lane-policy":
            lane_policy_file_path, i = _consume_option_value(
                flag_args, i, flag, inline_val
            )
        elif flag in ("--stack-yaml", "--stack-config"):
            stack_config_path, i = _consume_option_value(
                flag_args, i, flag, inline_val
            )
        elif flag == "--restricted-sink":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            restricted_sinks.append(val)
        elif flag == "--deny-lane-root":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            deny_lane_roots.append(val)
        elif flag == "--deny-lane":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            deny_lanes.append(val)
        elif flag == "--allow-lane-root":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            allow_lane_roots.append(val)
        elif flag == "--allow-lane":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            allow_lanes.append(val)
        elif flag == "--deny-remote":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            deny_remotes.append(val)
        elif flag == "--allow-remote":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            allow_remotes.append(val)
        elif flag == "--audit-log":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            if not val.strip():
                raise ValueError("Invalid --audit-log: path must not be empty.")
            audit_log_path = val
        elif flag == "--audit-hmac-key-env":
            val, i = _consume_option_value(flag_args, i, flag, inline_val)
            if not val.strip():
                raise ValueError(
                    "Invalid --audit-hmac-key-env: environment variable name must not be empty."
                )
            audit_hmac_key_env = val.strip()
        elif flag in ("-h", "--help"):
            if inline_val is not None:
                raise ValueError(f"Option {flag} does not accept a value.")
            return _ParsedWrapArgs(help=True)
        else:
            raise ValueError(f"Unknown wrap option: {_sanitize_cli_arg_for_error(raw_arg, 'option')}")

        i += 1

    if audit_hmac_key_env is not None and audit_log_path is None:
        raise ValueError("Option --audit-hmac-key-env requires --audit-log <path>.")

    if not cmd_part:
        raise ValueError(
            "Missing child command. Usage: mcp-cordon wrap [options] -- <cmd> [args...]"
        )

    base_config = _load_config_file(config_path) if config_path else {}

    base_secrets = base_config.get("secrets")
    if base_secrets is False and mode is None:
        merged_secrets: Any = False
    else:
        merged_secrets = dict(base_secrets) if isinstance(base_secrets, dict) else {}
        if mode is not None:
            merged_secrets["mode"] = mode

    raw_base_paths = base_config.get("paths")
    base_paths = raw_base_paths if isinstance(raw_base_paths, dict) else None
    base_top_excl = base_config.get(
        "exclude_projects", base_config.get("excludeProjects", [])
    )
    has_cli_paths = bool(allow_roots or deny_globs or exclude_projects)

    merged_paths: Any
    top_level_exclude: list[str] | None = None

    if raw_base_paths is False and not has_cli_paths:
        merged_paths = False
        if base_top_excl:
            top_level_exclude = list(base_top_excl)
    else:
        base_paths_excl = (
            base_paths.get("exclude_projects", base_paths.get("excludeProjects", []))
            if base_paths is not None
            else []
        )
        combined_exclude = [*base_paths_excl, *base_top_excl, *exclude_projects]
        default_use_deny = False if raw_base_paths is False else True
        base_use_deny = (
            base_paths.get(
                "use_default_deny_globs",
                base_paths.get("useDefaultDenyGlobs", default_use_deny),
            )
            if base_paths is not None
            else default_use_deny
        )
        merged_paths = {
            **(base_paths or {}),
            "use_default_deny_globs": bool(base_use_deny),
        }
        merged_paths.pop("useDefaultDenyGlobs", None)
        if allow_roots:
            existing_roots = (
                base_paths.get("allow_roots", base_paths.get("allowRoots", []))
                if base_paths is not None
                else []
            )
            merged_paths["allow_roots"] = [*existing_roots, *allow_roots]
            merged_paths.pop("allowRoots", None)
        if deny_globs:
            existing_globs = (
                base_paths.get("deny_globs", base_paths.get("denyGlobs", []))
                if base_paths is not None
                else []
            )
            merged_paths["deny_globs"] = [*existing_globs, *deny_globs]
            merged_paths.pop("denyGlobs", None)
        if combined_exclude:
            merged_paths["exclude_projects"] = combined_exclude
            merged_paths.pop("excludeProjects", None)

    base_tools = base_config.get("tools")
    merged_tools: dict[str, Any] = dict(base_tools) if isinstance(base_tools, dict) else {}
    if allow_tools:
        merged_tools["allow"] = [*merged_tools.get("allow", []), *allow_tools]
    if deny_tools:
        merged_tools["deny"] = [*merged_tools.get("deny", []), *deny_tools]
    if max_response_bytes is not None:
        merged_tools["max_response_bytes"] = max_response_bytes
        merged_tools.pop("maxResponseBytes", None)
    if on_oversize is not None:
        merged_tools["on_oversize"] = on_oversize
        merged_tools.pop("onOversize", None)

    has_cli_egress = bool(allow_domains or block_hosts or block_cidrs)
    raw_base_egress = base_config.get("egress")
    base_egress = raw_base_egress if isinstance(raw_base_egress, dict) else None
    merged_egress: Any = None
    include_egress = False

    if raw_base_egress is False and not has_cli_egress:
        merged_egress = False
        include_egress = True
    elif base_egress is not None or has_cli_egress:
        include_egress = True
        merged_egress = dict(base_egress) if base_egress is not None else {}
        if allow_domains:
            existing_domains = merged_egress.get(
                "allowed_domains", merged_egress.get("allowedDomains", [])
            )
            merged_egress["allowed_domains"] = [*existing_domains, *allow_domains]
            merged_egress.pop("allowedDomains", None)
        if block_hosts:
            existing_hosts = merged_egress.get(
                "blocked_hosts", merged_egress.get("blockedHosts", [])
            )
            merged_egress["blocked_hosts"] = [*existing_hosts, *block_hosts]
            merged_egress.pop("blockedHosts", None)
        if block_cidrs:
            existing_cidrs = merged_egress.get(
                "blocked_cidrs", merged_egress.get("blockedCidrs", [])
            )
            merged_egress["blocked_cidrs"] = [*existing_cidrs, *block_cidrs]
            merged_egress.pop("blockedCidrs", None)

    has_cli_untrusted_enable = frame_untrusted or block_high_injection
    raw_base_untrusted = base_config.get("untrusted")
    base_untrusted = (
        raw_base_untrusted if isinstance(raw_base_untrusted, dict) else None
    )
    merged_untrusted: Any = None
    include_untrusted = False

    if raw_base_untrusted is False and not has_cli_untrusted_enable:
        merged_untrusted = False
        include_untrusted = True
    elif base_untrusted is not None or has_cli_untrusted_enable:
        include_untrusted = True
        merged_untrusted = dict(base_untrusted) if base_untrusted is not None else {}
        if has_cli_untrusted_enable:
            merged_untrusted["enabled"] = True
            merged_untrusted["mode"] = (
                "block-high" if block_high_injection else "frame"
            )
        if trusted_tools:
            existing_trusted = merged_untrusted.get(
                "trusted_tools", merged_untrusted.get("trustedTools", [])
            )
            merged_untrusted["trusted_tools"] = [*existing_trusted, *trusted_tools]
            merged_untrusted.pop("trustedTools", None)

    has_cli_lanes = bool(
        lane_sink is not None
        or lane_policy_file_path is not None
        or stack_config_path is not None
        or restricted_sinks
        or deny_lane_roots
        or deny_lanes
        or allow_lane_roots
        or allow_lanes
        or deny_remotes
        or allow_remotes
    )
    raw_base_lanes = base_config.get("lanes")
    base_lanes = raw_base_lanes if isinstance(raw_base_lanes, dict) else None
    merged_lanes: dict[str, Any] | None = None
    if base_lanes is not None or has_cli_lanes:
        merged_lanes = dict(base_lanes) if base_lanes is not None else {}
        if lane_sink is not None:
            merged_lanes["sink"] = lane_sink
        if lane_policy_file_path is not None:
            merged_lanes["policy_file_path"] = lane_policy_file_path
            merged_lanes.pop("policyFilePath", None)
        if stack_config_path is not None:
            merged_lanes["stack_config_path"] = stack_config_path
            merged_lanes.pop("stackConfigPath", None)
        if restricted_sinks:
            existing_rs = merged_lanes.get(
                "restricted_sinks", merged_lanes.get("restrictedSinks", [])
            )
            merged_lanes["restricted_sinks"] = [*existing_rs, *restricted_sinks]
            merged_lanes.pop("restrictedSinks", None)
        if deny_lane_roots:
            existing_dr = merged_lanes.get(
                "denied_lane_roots", merged_lanes.get("deniedLaneRoots", [])
            )
            merged_lanes["denied_lane_roots"] = [*existing_dr, *deny_lane_roots]
            merged_lanes.pop("deniedLaneRoots", None)
        if deny_lanes:
            existing_dl = merged_lanes.get(
                "denied_lanes", merged_lanes.get("deniedLanes", [])
            )
            merged_lanes["denied_lanes"] = [*existing_dl, *deny_lanes]
            merged_lanes.pop("deniedLanes", None)
        if allow_lane_roots:
            existing_ar = merged_lanes.get(
                "allowed_lane_roots", merged_lanes.get("allowedLaneRoots", [])
            )
            merged_lanes["allowed_lane_roots"] = [*existing_ar, *allow_lane_roots]
            merged_lanes.pop("allowedLaneRoots", None)
        if allow_lanes:
            existing_al = merged_lanes.get(
                "allowed_lanes", merged_lanes.get("allowedLanes", [])
            )
            merged_lanes["allowed_lanes"] = [*existing_al, *allow_lanes]
            merged_lanes.pop("allowedLanes", None)
        if deny_remotes:
            existing_drem = merged_lanes.get(
                "denied_remotes", merged_lanes.get("deniedRemotes", [])
            )
            merged_lanes["denied_remotes"] = [*existing_drem, *deny_remotes]
            merged_lanes.pop("deniedRemotes", None)
        if allow_remotes:
            existing_arem = merged_lanes.get(
                "allowed_remotes", merged_lanes.get("allowedRemotes", [])
            )
            merged_lanes["allowed_remotes"] = [*existing_arem, *allow_remotes]
            merged_lanes.pop("allowedRemotes", None)

    merged_options: dict[str, Any] = {
        "secrets": merged_secrets,
        "paths": merged_paths,
        "tools": merged_tools,
    }
    if include_egress:
        merged_options["egress"] = merged_egress
    if include_untrusted:
        merged_options["untrusted"] = merged_untrusted
    if merged_lanes is not None:
        merged_options["lanes"] = merged_lanes
    if top_level_exclude:
        merged_options["exclude_projects"] = top_level_exclude

    return _ParsedWrapArgs(
        help=False,
        options=merged_options,
        max_line_bytes=max_line_bytes,
        audit_log_path=audit_log_path,
        audit_hmac_key_env=audit_hmac_key_env,
        command=cmd_part[0],
        command_args=cmd_part[1:],
    )


class _BoundedLineSplitter:
    """Streaming UTF-8 NDJSON line splitter with bounded line length (OOM protection)."""

    def __init__(
        self,
        on_line: Callable[[str], None],
        *,
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
        on_oversize_line: Callable[[], None] | None = None,
    ) -> None:
        self._on_line = on_line
        self._max_line_bytes = max_line_bytes
        self._on_oversize_line = on_oversize_line
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._parts: list[str] = []
        self._buffered_bytes = 0
        self._dropping_oversize = False

    def _emit_line(self, raw: str) -> None:
        line = raw[:-1] if raw.endswith("\r") else raw
        self._on_line(line)

    def _process_text(self, text: str) -> None:
        if not text:
            return
        offset = 0
        length = len(text)
        while offset < length:
            nl_idx = text.find("\n", offset)
            if nl_idx == -1:
                tail = text[offset:]
                if not self._dropping_oversize:
                    tail_bytes = len(tail.encode("utf-8", errors="replace"))
                    if self._buffered_bytes + tail_bytes > self._max_line_bytes:
                        self._parts.clear()
                        self._buffered_bytes = 0
                        self._dropping_oversize = True
                        if self._on_oversize_line is not None:
                            self._on_oversize_line()
                    else:
                        self._parts.append(tail)
                        self._buffered_bytes += tail_bytes
                return

            segment = text[offset:nl_idx]
            offset = nl_idx + 1

            if self._dropping_oversize:
                self._dropping_oversize = False
                self._parts.clear()
                self._buffered_bytes = 0
                continue

            seg_bytes = len(segment.encode("utf-8", errors="replace"))
            if self._buffered_bytes + seg_bytes > self._max_line_bytes:
                self._parts.clear()
                self._buffered_bytes = 0
                if self._on_oversize_line is not None:
                    self._on_oversize_line()
                continue

            if self._parts:
                self._parts.append(segment)
                complete_line = "".join(self._parts)
                self._parts.clear()
            else:
                complete_line = segment
            self._buffered_bytes = 0
            self._emit_line(complete_line)

    def push(self, chunk: bytes) -> None:
        decoded = self._decoder.decode(chunk, final=False)
        self._process_text(decoded)

    def flush(self) -> None:
        trailing = self._decoder.decode(b"", final=True)
        if trailing:
            self._process_text(trailing)
        if not self._dropping_oversize and self._parts:
            remaining = "".join(self._parts)
            self._parts.clear()
            self._buffered_bytes = 0
            self._emit_line(remaining)
        else:
            self._parts.clear()
            self._buffered_bytes = 0
            self._dropping_oversize = False


def _read_chunk(stream: Any) -> bytes:
    if hasattr(stream, "read1"):
        return stream.read1(65536)
    return stream.read(4096)


def _compact_json_line(obj: Any) -> bytes:
    try:
        return (
            json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n"
        ).encode("utf-8")
    except UnicodeEncodeError:
        return (
            json.dumps(obj, separators=(",", ":"), ensure_ascii=True) + "\n"
        ).encode("ascii")


def _run_wrap(argv: Sequence[str]) -> int:
    parsed = _parse_wrap_args(argv)
    if parsed.help:
        _print_help()
        return 0

    assert parsed.options is not None
    options = dict(parsed.options)
    max_line_bytes = parsed.max_line_bytes

    audit_sink: AuditLedgerSink | None = None
    if parsed.audit_log_path is not None:
        hmac_key = (
            resolve_audit_hmac_key_from_env(parsed.audit_hmac_key_env)
            if parsed.audit_hmac_key_env is not None
            else None
        )
        audit_sink = AuditLedgerSink(
            parsed.audit_log_path,
            hmac_key=hmac_key,
            policy=options,
        )
        prev_on_violation = options.get("on_violation", options.get("onViolation"))
        sink_ref = audit_sink

        def _on_violation_with_audit(ev: Any) -> None:
            sink_ref.append(ev)
            if callable(prev_on_violation):
                prev_on_violation(ev)

        options["on_violation"] = _on_violation_with_audit
        options.pop("onViolation", None)

    try:
        engine = create_message_guard(options)
    except Exception:
        if audit_sink is not None:
            audit_sink.close()
        raise

    raw_secrets = options.get("secrets")
    secret_opts: dict[str, Any] | None = (
        None
        if raw_secrets is False
        else {"mode": "redact", **(raw_secrets if isinstance(raw_secrets, dict) else {})}
    )

    try:
        child = subprocess.Popen(
            [parsed.command, *parsed.command_args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None,
        )
    except Exception:
        if audit_sink is not None:
            audit_sink.close()
        raise
    assert child.stdin is not None and child.stdout is not None
    child_stdin = child.stdin
    child_stdout = child.stdout

    stdout_lock = threading.Lock()
    state_lock = threading.Lock()
    pending_mixed_batches: list[tuple[set[Any], list[dict[str, Any]]]] = []

    def safe_write_stdout(data: bytes) -> None:
        with stdout_lock:
            try:
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
            except (BrokenPipeError, OSError):
                pass

    def safe_write_child(data: bytes) -> None:
        try:
            child_stdin.write(data)
            child_stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass

    def emit_oversize_error(direction: ViolationDirection) -> None:
        if audit_sink is not None:
            try:
                audit_sink.append(
                    {
                        "ruleId": "max_line_bytes",
                        "category": "size",
                        "direction": direction,
                        "action": "blocked",
                    }
                )
            except Exception:
                pass
        oversize_err = {
            "jsonrpc": "2.0",
            "id": None,
            "error": create_blocked_jsonrpc_error("max_line_bytes", category="size"),
        }
        safe_write_stdout(_compact_json_line(oversize_err))

    def handle_inbound_line(line: str) -> None:
        if not line.strip():
            return
        try:
            payload = json.loads(line)
        except Exception:
            parse_err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32700,
                    "message": "Parse error: invalid JSON",
                },
            }
            safe_write_stdout(_compact_json_line(parse_err))
            return

        evicted_errs: list[dict[str, Any]] | None = None
        is_coalesced_mixed = False
        with state_lock:
            decision = engine.inspect_inbound(payload)
            if (
                decision.action == "forward"
                and isinstance(decision.message, list)
                and isinstance(decision.error_response, list)
                and len(decision.error_response) > 0
            ):
                expected_ids: set[Any] = set()
                for item in decision.message:
                    if isinstance(item, dict):
                        item_id = item.get("id")
                        if isinstance(item_id, str) or (
                            isinstance(item_id, (int, float))
                            and not isinstance(item_id, bool)
                            and math.isfinite(item_id)
                        ):
                            expected_ids.add(item_id)
                if expected_ids:
                    if len(pending_mixed_batches) >= _MAX_PENDING_MIXED_BATCHES:
                        _, evicted_errs = pending_mixed_batches.pop(0)
                    pending_mixed_batches.append((expected_ids, decision.error_response))
                    is_coalesced_mixed = True

        # Perform all pipe/stdout writes strictly outside state_lock to prevent
        # bidirectional pipe deadlocks when OS pipe buffers fill.
        if evicted_errs is not None:
            safe_write_stdout(_compact_json_line(evicted_errs))
        if is_coalesced_mixed:
            safe_write_child(_compact_json_line(decision.message))
            return

        if decision.error_response is not None:
            safe_write_stdout(_compact_json_line(decision.error_response))
        if decision.action in ("block", "drop"):
            return
        out_msg = decision.message if decision.message is not None else payload
        safe_write_child(_compact_json_line(out_msg))

    def handle_outbound_line(line: str) -> None:
        if not line.strip():
            return
        try:
            payload = json.loads(line)
        except Exception:
            if secret_opts is not None:
                redacted_res = redact_text(line, secret_opts)
                if audit_sink is not None and redacted_res.matches:
                    seen_rules: set[str] = set()
                    for m in redacted_res.matches:
                        if m.rule_id not in seen_rules:
                            seen_rules.add(m.rule_id)
                            try:
                                audit_sink.append(
                                    {
                                        "ruleId": m.rule_id,
                                        "category": "secret",
                                        "direction": "outbound",
                                        "action": "redacted",
                                    }
                                )
                            except Exception:
                                pass
                out_line = redacted_res.text
            else:
                out_line = line
            safe_write_stdout((out_line + "\n").encode("utf-8", errors="replace"))
            return

        to_send: Any
        with state_lock:
            inspected = engine.inspect_outbound(payload)
            to_send = inspected
            if isinstance(inspected, list) and pending_mixed_batches:
                match_idx = -1
                for idx, (expected_ids, _) in enumerate(pending_mixed_batches):
                    if any(
                        isinstance(item, dict) and item.get("id") in expected_ids
                        for item in inspected
                    ):
                        match_idx = idx
                        break
                if match_idx != -1:
                    _, blocked_errors = pending_mixed_batches.pop(match_idx)
                    to_send = [*inspected, *blocked_errors]

        safe_write_stdout(_compact_json_line(to_send))

    inbound_splitter = _BoundedLineSplitter(
        handle_inbound_line,
        max_line_bytes=max_line_bytes,
        on_oversize_line=lambda: emit_oversize_error("inbound"),
    )
    outbound_splitter = _BoundedLineSplitter(
        handle_outbound_line,
        max_line_bytes=max_line_bytes,
        on_oversize_line=lambda: emit_oversize_error("outbound"),
    )

    stop_event = threading.Event()
    wake_r: int | None = None
    wake_w: int | None = None
    if os.name == "posix":
        try:
            wake_r, wake_w = os.pipe()
        except OSError:
            wake_r = wake_w = None

    def _safe_push(splitter: _BoundedLineSplitter, chunk: bytes) -> None:
        try:
            splitter.push(chunk)
        except Exception:
            pass

    def _safe_flush(splitter: _BoundedLineSplitter) -> None:
        try:
            splitter.flush()
        except Exception:
            pass

    def pump_stdin() -> None:
        try:
            stdin_fd: int | None = None
            try:
                stdin_fd = sys.stdin.fileno()
            except (OSError, ValueError, AttributeError):
                stdin_fd = None

            if stdin_fd is not None and wake_r is not None:
                sel = selectors.DefaultSelector()
                use_selector = False
                try:
                    sel.register(stdin_fd, selectors.EVENT_READ, "stdin")
                    sel.register(wake_r, selectors.EVENT_READ, "wake")
                    use_selector = True
                except (OSError, ValueError):
                    sel.close()

                if use_selector:
                    try:
                        while not stop_event.is_set():
                            try:
                                events = sel.select()
                            except (OSError, ValueError):
                                break
                            ready_tags = {key.data for key, _ in events}
                            if "wake" in ready_tags or stop_event.is_set():
                                break
                            if "stdin" in ready_tags:
                                chunk = os.read(stdin_fd, 65536)
                                if not chunk:
                                    _safe_flush(inbound_splitter)
                                    break
                                _safe_push(inbound_splitter, chunk)
                    finally:
                        sel.close()
                else:
                    while not stop_event.is_set():
                        chunk = os.read(stdin_fd, 65536)
                        if not chunk:
                            _safe_flush(inbound_splitter)
                            break
                        _safe_push(inbound_splitter, chunk)
            elif stdin_fd is not None:
                while not stop_event.is_set():
                    chunk = os.read(stdin_fd, 65536)
                    if not chunk:
                        _safe_flush(inbound_splitter)
                        break
                    _safe_push(inbound_splitter, chunk)
            else:
                stdin_buf = sys.stdin.buffer
                while not stop_event.is_set():
                    try:
                        chunk = _read_chunk(stdin_buf)
                    except ValueError:
                        break
                    if not chunk:
                        _safe_flush(inbound_splitter)
                        break
                    _safe_push(inbound_splitter, chunk)
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                child_stdin.close()
            except (BrokenPipeError, OSError, ValueError):
                pass

    def pump_stdout() -> None:
        try:
            stdout_fd: int | None = None
            try:
                stdout_fd = child_stdout.fileno()
            except (OSError, ValueError, AttributeError):
                stdout_fd = None

            if stdout_fd is not None:
                while True:
                    chunk = os.read(stdout_fd, 65536)
                    if not chunk:
                        break
                    _safe_push(outbound_splitter, chunk)
            else:
                while True:
                    try:
                        chunk = _read_chunk(child_stdout)
                    except ValueError:
                        break
                    if not chunk:
                        break
                    _safe_push(outbound_splitter, chunk)
            _safe_flush(outbound_splitter)
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                child_stdout.close()
            except (BrokenPipeError, OSError, ValueError):
                pass

    # Forward SIGINT and SIGTERM cleanly to child when on main thread.
    prev_handlers: dict[int, Any] = {}
    if threading.current_thread() is threading.main_thread():
        def _forward_sig(signum: int, _frame: Any) -> None:
            if child.poll() is None:
                try:
                    child.send_signal(signum)
                except OSError:
                    pass

        for sig_name in ("SIGINT", "SIGTERM"):
            sig_val = getattr(signal, sig_name, None)
            if sig_val is not None:
                try:
                    prev_handlers[sig_val] = signal.getsignal(sig_val)
                    signal.signal(sig_val, _forward_sig)
                except (OSError, ValueError):
                    pass

    stdin_thread = threading.Thread(target=pump_stdin, name="mcp-cordon-stdin", daemon=True)
    stdout_thread = threading.Thread(target=pump_stdout, name="mcp-cordon-stdout", daemon=False)
    stdin_thread.start()
    stdout_thread.start()

    try:
        returncode = child.wait()
        stdout_thread.join()
        stop_event.set()
        if wake_w is not None:
            try:
                os.write(wake_w, b"x")
            except OSError:
                pass
            stdin_thread.join(timeout=1.0)
        with state_lock:
            remaining_batches = [errs for _, errs in pending_mixed_batches]
            pending_mixed_batches.clear()
        for remaining_errs in remaining_batches:
            safe_write_stdout(_compact_json_line(remaining_errs))
    finally:
        if audit_sink is not None:
            audit_sink.close()
        for fd in (wake_r, wake_w):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        for sig_val, prev in prev_handlers.items():
            try:
                signal.signal(sig_val, prev)
            except (OSError, ValueError):
                pass

    if returncode < 0:
        return 128 + (-returncode)
    return returncode


def _run_check(argv: Sequence[str]) -> int:
    redact_mode = False
    json_mode = False
    config_path: str | None = None
    target_file: str | None = None
    positional_only = False

    i = 0
    while i < len(argv):
        raw_arg = argv[i]
        if positional_only:
            if target_file is not None:
                raise ValueError(f"Unexpected extra positional argument: {_sanitize_cli_arg_for_error(raw_arg, 'positional')}")
            target_file = raw_arg
            i += 1
            continue

        if raw_arg == "--":
            positional_only = True
            i += 1
            continue

        if raw_arg == "-":
            if target_file is not None:
                raise ValueError(f"Unexpected extra positional argument: {_sanitize_cli_arg_for_error(raw_arg, 'positional')}")
            target_file = "-"
            i += 1
            continue

        flag, inline_val = _split_long_flag(raw_arg)
        if flag == "--redact":
            if inline_val is not None:
                raise ValueError(f"Option {flag} does not accept a value.")
            redact_mode = True
        elif flag == "--json":
            if inline_val is not None:
                raise ValueError(f"Option {flag} does not accept a value.")
            json_mode = True
        elif flag == "--config":
            config_path, i = _consume_option_value(argv, i, flag, inline_val)
        elif flag in ("-h", "--help"):
            if inline_val is not None:
                raise ValueError(f"Option {flag} does not accept a value.")
            _print_help()
            return 0
        else:
            if raw_arg.startswith("-"):
                raise ValueError(f"Unknown check option: {_sanitize_cli_arg_for_error(raw_arg, 'option')}")
            if target_file is not None:
                raise ValueError(f"Unexpected extra positional argument: {_sanitize_cli_arg_for_error(raw_arg, 'positional')}")
            target_file = raw_arg
        i += 1

    if redact_mode and json_mode:
        raise ValueError("Options --redact and --json are mutually exclusive.")

    secret_options: dict[str, Any] | None = None
    if config_path is not None:
        cfg = _load_config_file(config_path)
        if isinstance(cfg.get("secrets"), dict):
            secret_options = dict(cfg["secrets"])

    source_label = "stdin" if (not target_file or target_file == "-") else target_file
    if not target_file or target_file == "-":
        input_text = sys.stdin.buffer.read().decode("utf-8", errors="replace")
    else:
        with open(target_file, "rb") as fh:
            input_text = fh.read().decode("utf-8", errors="replace")

    if redact_mode:
        res = redact_text(input_text, secret_options)
        sys.stdout.write(res.text)
        sys.stdout.flush()
        return 0

    scan_res = scan_text(input_text, secret_options)
    enriched = _enrich_matches_with_line_col(input_text, scan_res.matches)

    if json_mode:
        sys.stdout.write(
            json.dumps(
                {
                    "source": source_label,
                    "matched": scan_res.matched,
                    "matchCount": len(enriched),
                    "matches": enriched,
                },
                indent=2,
            )
            + "\n"
        )
    elif not scan_res.matched:
        sys.stdout.write(f"OK: no secrets detected ({source_label}).\n")
    else:
        sys.stdout.write(f"FOUND {len(enriched)} secret(s) in {source_label}:\n")
        for m in enriched:
            sys.stdout.write(
                f"  {m['line']}:{m['column']} [{m['confidence']}] {m['ruleId']} ({m['category']})\n"
            )
    sys.stdout.flush()
    return 1 if scan_res.matched else 0


def _parse_payload_text(raw_text: str) -> Any:
    trimmed = raw_text.strip()
    if not trimmed:
        return None
    if trimmed.startswith("{") or trimmed.startswith("["):
        try:
            return json.loads(trimmed)
        except Exception:
            return raw_text
    return raw_text


def _run_check_lane(argv: Sequence[str]) -> int:
    sink: str | None = None
    paths: list[str] = []
    cwd: str | None = None
    repo_path: str | None = None
    lane: str | None = None
    policy_file_path: str | None = None
    stack_config_path: str | None = None
    restricted_sinks: list[str] = []
    denied_lane_roots: list[str] = []
    denied_lanes: list[str] = []
    allowed_lane_roots: list[str] = []
    allowed_lanes: list[str] = []
    denied_remotes: list[str] = []
    allowed_remotes: list[str] = []
    inline_payload: str | None = None
    payload_file: str | None = None
    use_env = True
    json_mode = False

    i = 0
    while i < len(argv):
        raw_arg = argv[i]
        flag, inline_val = _split_long_flag(raw_arg)

        if flag == "--sink":
            sink, i = _consume_option_value(argv, i, flag, inline_val)
        elif flag == "--path":
            val, i = _consume_option_value(argv, i, flag, inline_val)
            paths.append(val)
        elif flag == "--cwd":
            cwd, i = _consume_option_value(argv, i, flag, inline_val)
        elif flag in ("--repo-path", "--repo"):
            repo_path, i = _consume_option_value(argv, i, flag, inline_val)
        elif flag == "--lane":
            lane, i = _consume_option_value(argv, i, flag, inline_val)
        elif flag == "--policy":
            policy_file_path, i = _consume_option_value(argv, i, flag, inline_val)
        elif flag in ("--stack-yaml", "--stack-config"):
            stack_config_path, i = _consume_option_value(argv, i, flag, inline_val)
        elif flag == "--restricted-sink":
            val, i = _consume_option_value(argv, i, flag, inline_val)
            restricted_sinks.append(val)
        elif flag in ("--deny-root", "--deny-lane-root"):
            val, i = _consume_option_value(argv, i, flag, inline_val)
            denied_lane_roots.append(val)
        elif flag == "--deny-lane":
            val, i = _consume_option_value(argv, i, flag, inline_val)
            denied_lanes.append(val)
        elif flag in ("--allow-root", "--allow-lane-root"):
            val, i = _consume_option_value(argv, i, flag, inline_val)
            allowed_lane_roots.append(val)
        elif flag == "--allow-lane":
            val, i = _consume_option_value(argv, i, flag, inline_val)
            allowed_lanes.append(val)
        elif flag == "--deny-remote":
            val, i = _consume_option_value(argv, i, flag, inline_val)
            denied_remotes.append(val)
        elif flag == "--allow-remote":
            val, i = _consume_option_value(argv, i, flag, inline_val)
            allowed_remotes.append(val)
        elif flag == "--payload":
            inline_payload, i = _consume_option_value(argv, i, flag, inline_val)
        elif flag == "--payload-file":
            payload_file, i = _consume_option_value(argv, i, flag, inline_val)
        elif flag == "--no-env":
            if inline_val is not None:
                raise ValueError(f"Option {flag} does not accept a value.")
            use_env = False
        elif flag == "--json":
            if inline_val is not None:
                raise ValueError(f"Option {flag} does not accept a value.")
            json_mode = True
        elif flag in ("-h", "--help"):
            if inline_val is not None:
                raise ValueError(f"Option {flag} does not accept a value.")
            _print_help()
            return 0
        else:
            raise ValueError(f"Unknown check-lane option: {_sanitize_cli_arg_for_error(raw_arg, 'option')}")
        i += 1

    if inline_payload is not None and payload_file is not None:
        raise ValueError("Options --payload and --payload-file are mutually exclusive.")

    has_env_policy_file = use_env and bool(
        os.environ.get("MCP_CORDON_LANE_POLICY_FILE", "").strip()
    )
    if (
        (sink is None or not sink.strip(" "))
        and policy_file_path is None
        and not has_env_policy_file
    ):
        raise ValueError("Missing required option --sink <name>.")

    has_payload = False
    payload: Any = None
    if inline_payload is not None:
        payload = _parse_payload_text(inline_payload)
        has_payload = payload is not None
    elif payload_file is not None:
        if payload_file == "-":
            raw_text = sys.stdin.buffer.read().decode("utf-8", errors="replace")
        else:
            with open(payload_file, encoding="utf-8") as fh:
                raw_text = fh.read()
        payload = _parse_payload_text(raw_text)
        has_payload = payload is not None

    input_dict: dict[str, Any] = {}
    if sink is not None:
        input_dict["sink"] = sink
    if cwd is not None:
        input_dict["cwd"] = cwd
    if repo_path is not None:
        input_dict["repo_path"] = repo_path
    if lane is not None:
        input_dict["lane"] = lane
    if paths:
        input_dict["paths"] = paths
    if has_payload:
        input_dict["payload"] = payload

    policy_opts = LaneIsolationPolicyOptions(
        sink=sink,
        use_env=use_env,
        policy_file_path=policy_file_path,
        stack_config_path=stack_config_path,
        restricted_sinks=tuple(restricted_sinks) if restricted_sinks else None,
        denied_lane_roots=tuple(denied_lane_roots) if denied_lane_roots else None,
        denied_lanes=tuple(denied_lanes) if denied_lanes else None,
        allowed_lane_roots=tuple(allowed_lane_roots) if allowed_lane_roots else None,
        allowed_lanes=tuple(allowed_lanes) if allowed_lanes else None,
        denied_remotes=tuple(denied_remotes) if denied_remotes else None,
        allowed_remotes=tuple(allowed_remotes) if allowed_remotes else None,
    )

    result = check_lane_isolation(LaneCheckInput(**input_dict) if input_dict else LaneCheckInput(), policy_opts)

    if json_mode:
        sys.stdout.write(json.dumps(result.to_dict(), indent=2) + "\n")
        sys.stdout.flush()
    elif result.allowed:
        lane_suffix = f" (lane: {result.resolved_lane})" if result.resolved_lane else ""
        restriction_note = "" if result.restricted_sink else " [non-restricted sink]"
        sys.stdout.write(
            f"ALLOW: sink={result.sink}{lane_suffix}{restriction_note}\n"
        )
        sys.stdout.flush()
    else:
        path_suffix = (
            f" (matchedPath: {result.matched_path})" if result.matched_path else ""
        )
        hint_suffix = (
            f". Recovery hint: {result.recovery_hint}" if result.recovery_hint else ""
        )
        sys.stderr.write(
            f"DENY [{result.code or 'LANE_ISOLATION_DENIED'}]: sink={result.sink} - {result.reason or 'Policy denied'}{path_suffix}{hint_suffix}\n"
        )
        sys.stderr.flush()

    return 0 if result.allowed else MCP_CORDON_LANE_DENIED_EXIT_CODE


def _run_verify_audit(argv: Sequence[str]) -> int:
    hmac_key_env: str | None = None
    allow_empty = False
    json_mode = False
    target_file: str | None = None
    positional_only = False

    i = 0
    while i < len(argv):
        raw_arg = argv[i]
        if positional_only:
            if target_file is not None:
                raise ValueError(f"Unexpected extra positional argument: {_sanitize_cli_arg_for_error(raw_arg, 'positional')}")
            target_file = raw_arg
            i += 1
            continue

        if raw_arg == "--":
            positional_only = True
            i += 1
            continue

        flag, inline_val = _split_long_flag(raw_arg)
        if flag == "--hmac-key-env":
            val, i = _consume_option_value(argv, i, flag, inline_val)
            if not val.strip():
                raise ValueError(
                    "Invalid --hmac-key-env: environment variable name must not be empty."
                )
            hmac_key_env = val.strip()
        elif flag == "--allow-empty":
            if inline_val is not None:
                raise ValueError(f"Option {flag} does not accept a value.")
            allow_empty = True
        elif flag == "--json":
            if inline_val is not None:
                raise ValueError(f"Option {flag} does not accept a value.")
            json_mode = True
        elif flag in ("-h", "--help"):
            if inline_val is not None:
                raise ValueError(f"Option {flag} does not accept a value.")
            _print_help()
            return 0
        else:
            if raw_arg.startswith("-"):
                raise ValueError(f"Unknown verify-audit option: {_sanitize_cli_arg_for_error(raw_arg, 'option')}")
            if target_file is not None:
                raise ValueError(f"Unexpected extra positional argument: {_sanitize_cli_arg_for_error(raw_arg, 'positional')}")
            target_file = raw_arg
        i += 1

    if not target_file or not target_file.strip():
        raise ValueError(
            "Missing required <ledger.jsonl> path. Usage: mcp-cordon verify-audit [--hmac-key-env <ENV_VAR>] [--json] <ledger.jsonl>"
        )

    hmac_key = (
        resolve_audit_hmac_key_from_env(hmac_key_env)
        if hmac_key_env is not None
        else None
    )
    verify_res = verify_audit_ledger(
        target_file,
        hmac_key=hmac_key,
        allow_empty=allow_empty,
    )

    if json_mode:
        sys.stdout.write(json.dumps(verify_res.to_dict(), indent=2) + "\n")
        sys.stdout.flush()
    elif verify_res.valid:
        hmac_suffix = ", hmac=verified" if verify_res.hmac_verified else ""
        sys.stdout.write(
            f"OK: audit ledger intact ({verify_res.record_count} record(s), headHash={verify_res.head_hash or 'none'}{hmac_suffix}).\n"
        )
        sys.stdout.flush()
    else:
        loc_suffix = (
            f" (line {verify_res.failed_at_line})"
            if verify_res.failed_at_line is not None
            else ""
        )
        sys.stderr.write(
            f"INVALID [{verify_res.code or 'TAMPERED'}]{loc_suffix}: {verify_res.reason or 'Audit ledger verification failed.'}\n"
        )
        sys.stderr.flush()

    return (
        AUDIT_VERIFY_OK_EXIT_CODE
        if verify_res.valid
        else AUDIT_VERIFY_FAILED_EXIT_CODE
    )


def _run_skill_audit(argv: Sequence[str]) -> int:
    strict = False
    json_mode = False
    target_path: str | None = None
    max_file_bytes: int | None = None
    max_files: int | None = None
    allowed_outbound_hosts: list[str] = []

    i = 0
    while i < len(argv):
        raw_arg = argv[i]
        flag, inline_val = _split_long_flag(raw_arg)
        if flag == "--strict":
            if inline_val is not None:
                raise ValueError(f"Option {flag} does not accept a value.")
            strict = True
        elif flag == "--json":
            if inline_val is not None:
                raise ValueError(f"Option {flag} does not accept a value.")
            json_mode = True
        elif flag == "--allow-domain":
            val, i = _consume_option_value(argv, i, flag, inline_val)
            allowed_outbound_hosts.append(val)
        elif flag == "--max-bytes":
            val, i = _consume_option_value(argv, i, flag, inline_val)
            max_file_bytes = _parse_strict_positive_int(val, "--max-bytes")
        elif flag == "--max-files":
            val, i = _consume_option_value(argv, i, flag, inline_val)
            max_files = _parse_strict_positive_int(val, "--max-files")
        elif flag in ("-h", "--help"):
            if inline_val is not None:
                raise ValueError(f"Option {flag} does not accept a value.")
            _print_help()
            return 0
        else:
            if raw_arg.startswith("-"):
                raise ValueError(f"Unknown skill-audit option: {_sanitize_cli_arg_for_error(raw_arg, 'option')}")
            if target_path is not None:
                raise ValueError(f"Unexpected extra positional argument: {_sanitize_cli_arg_for_error(raw_arg, 'positional')}")
            target_path = raw_arg
        i += 1

    if not target_path or not target_path.strip():
        raise ValueError(
            "Missing required <path>. Usage: mcp-cordon skill-audit <path> [--strict] [--json]"
        )

    opts: dict[str, Any] = {"mode": "strict" if strict else "warn"}
    if allowed_outbound_hosts:
        opts["allowedOutboundHosts"] = allowed_outbound_hosts
    if max_file_bytes is not None:
        opts["maxFileBytes"] = max_file_bytes
    if max_files is not None:
        opts["maxFiles"] = max_files

    res = audit_skill_path(target_path, opts)

    if json_mode:
        sys.stdout.write(json.dumps(res.to_dict(), indent=2) + "\n")
        sys.stdout.flush()
    elif res.passed:
        warn_suffix = (
            f" ({res.finding_count} warning(s))" if res.finding_count > 0 else ""
        )
        sys.stdout.write(
            f"OK: skill audit passed ({res.files_scanned} file(s), mode={res.mode}){warn_suffix}.\n"
        )
        for f in res.findings:
            sys.stdout.write(
                f"  [{f.severity}] {f.file}:{f.line}:{f.column} {f.rule_id}: {f.message}\n"
            )
        sys.stdout.flush()
    else:
        sys.stderr.write(
            f"FAIL: skill audit found {res.finding_count} finding(s) "
            f"(highest={res.highest_severity}, mode={res.mode}).\n"
        )
        for f in res.findings:
            sys.stderr.write(
                f"  [{f.severity}] {f.file}:{f.line}:{f.column} {f.rule_id}: {f.message}\n"
            )
        sys.stderr.flush()

    return SKILL_AUDIT_OK_EXIT_CODE if res.passed else SKILL_AUDIT_FAILED_EXIT_CODE


def run_cli(argv: Sequence[str] | None = None) -> int:
    """Programmatic entry point returning an integer exit code (raises on invalid args)."""
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        _print_help()
        return 0

    cmd = args[0]
    rest = args[1:]

    if cmd in ("-v", "--version"):
        sys.stdout.write(f"{VERSION}\n")
        sys.stdout.flush()
        return 0

    if cmd == "wrap":
        return _run_wrap(rest)

    if cmd == "check":
        return _run_check(rest)

    if cmd == "check-lane":
        return _run_check_lane(rest)

    if cmd == "verify-audit":
        return _run_verify_audit(rest)

    if cmd == "skill-audit":
        return _run_skill_audit(rest)

    raise ValueError(
        f'Unknown command "{_sanitize_cli_arg_for_error(cmd, "command")}". Run "mcp-cordon --help" for usage.'
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Console script entry point for `mcp-cordon`."""
    try:
        return run_cli(argv)
    except BrokenPipeError:
        return 0
    except Exception as err:
        sys.stderr.write(f"mcp-cordon error: {_sanitize_cli_error_message(str(err))}\n")
        sys.stderr.flush()
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
