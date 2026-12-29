"""JSON-RPC 2.0 message guard engine and sync/async `@guard_tool` decorator."""

from __future__ import annotations

import functools
import inspect
import json
import math
import os
import re
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Literal, Mapping, Sequence, TypeVar

from .egress import (
    OutboundUrlPolicy,
    check_outbound_url,
    inspect_value_urls,
    is_http_url_string,
)
from .lanes import (
    LaneIsolationPolicyOptions,
    build_lane_check_input_from_mcp,
    check_lane_isolation,
    coerce_lane_isolation_policy_options,
    resolve_request_sink,
)
from .paths import (
    PathPolicyOptions,
    check_path,
    has_active_path_policy,
    inspect_value_paths,
)
from .policy import (
    MCP_CORDON_BLOCKED_CODE,
    GuardOptions,
    ToolPolicyOptions,
    UntrustedGuardOptions,
    ViolationCategory,
    ViolationDirection,
    ViolationEvent,
    apply_untrusted_output_policy,
    check_allowed_arg_keys,
    check_tool_policy,
    coerce_guard_options,
    coerce_tool_policy_options,
    create_blocked_jsonrpc_error,
    emit_violation,
    enforce_response_size,
    resolve_effective_egress_options,
    resolve_effective_egress_options_for_tool,
    resolve_effective_path_options,
    resolve_effective_path_options_for_tool,
    resolve_effective_secret_options,
    resolve_effective_untrusted_options,
    resolve_effective_untrusted_options_for_tool,
    resolve_tool_contract,
)
from .recovery import resolve_recovery_hint, sanitize_public_rule_id
from .secrets import (
    SecretScanOptions,
    ValueSecretFinding,
    scan_value,
)

JsonRpcId = str | int | float
OnBlockMode = Literal["raise", "mcp-error"]
F = TypeVar("F", bound=Callable[..., Any])

_MAX_PENDING_REQUESTS = 10_000
_MAX_BATCH_SIZE = 100

_PROTOCOL_EXEMPT_SIZE_METHODS: frozenset[str] = frozenset(
    {
        "initialize",
        "ping",
        "tools/list",
        "resources/list",
        "resources/templates/list",
        "prompts/list",
    }
)

_PROTOCOL_EXEMPT_LANE_METHODS: frozenset[str] = frozenset(
    {
        "initialize",
        "notifications/initialized",
        "ping",
        "tools/list",
        "resources/list",
        "resources/templates/list",
        "prompts/list",
        "notifications/cancelled",
        "logging/setLevel",
    }
)

_MCP_LOG_LEVELS: frozenset[str] = frozenset(
    {
        "debug",
        "info",
        "notice",
        "warning",
        "error",
        "critical",
        "alert",
        "emergency",
    }
)


def _is_tool_error_result(result: Any) -> bool:
    if isinstance(result, Mapping):
        return result.get("isError") is True or result.get("is_error") is True
    try:
        return (
            getattr(result, "isError", False) is True
            or getattr(result, "is_error", False) is True
        )
    except Exception:
        return False


class McpCordonError(Exception):
    """Exception raised when mcp-cordon blocks a tool call or response."""

    def __init__(
        self,
        rule_id: str,
        category: ViolationCategory,
        details: dict[str, Any] | None = None,
        *,
        recovery_hint: str | None = None,
    ) -> None:
        super().__init__(
            f"Blocked by mcp-cordon policy (rule: {sanitize_public_rule_id(rule_id)})"
        )
        self.code: int = MCP_CORDON_BLOCKED_CODE
        self.rule_id: str = rule_id
        self.category: ViolationCategory = category
        self.recovery_hint: str = recovery_hint or resolve_recovery_hint(
            category=category, rule_id=rule_id
        )
        self.details: dict[str, Any] | None = details


@dataclass(frozen=True)
class GuardToolOptions(GuardOptions):
    on_block: OnBlockMode = "raise"


@dataclass(frozen=True)
class InboundDecision:
    action: Literal["forward", "block", "drop"]
    message: Any = None
    error_response: Any = None


@dataclass(frozen=True)
class _PendingRequestInfo:
    method: str
    tool_name: str | None = None
    resource_uri: str | None = None


_FILE_SCHEME_STRIP_RE = re.compile(r"[\x00-\x20]+")
_FILE_SCHEME_PREFIX_RE = re.compile(r"\Afile:", re.IGNORECASE)
_MISSING = object()


def _is_file_uri(uri: str) -> bool:
    return _FILE_SCHEME_PREFIX_RE.match(_FILE_SCHEME_STRIP_RE.sub("", uri)) is not None


def _has_valid_request_id(val: Any) -> bool:
    if isinstance(val, str):
        return True
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return math.isfinite(val)
    return False


def _first_secret_rule_id(findings: Sequence[ValueSecretFinding]) -> str:
    for f in findings:
        if f.matches:
            return f.matches[0].rule_id
    return "secret_detected"


def _emit_secret_findings(
    options: GuardOptions | None,
    findings: Sequence[ValueSecretFinding],
    direction: ViolationDirection,
    action: Literal["blocked", "redacted", "audited"],
    *,
    method: str | None = None,
    tool_name: str | None = None,
) -> None:
    for finding in findings:
        counts_by_rule: dict[str, int] = {}
        for m in finding.matches:
            counts_by_rule[m.rule_id] = counts_by_rule.get(m.rule_id, 0) + 1
        for rule_id, match_count in counts_by_rule.items():
            emit_violation(
                options,
                rule_id=rule_id,
                category="secret",
                direction=direction,
                action=action,
                method=method,
                tool_name=tool_name,
                field_path=finding.field_path or None,
                match_count=match_count,
            )


def _safe_format_value_for_error(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    except Exception:
        return str(value)


def _with_mode(opts: SecretScanOptions, mode: Literal["redact", "block", "audit"]) -> SecretScanOptions:
    return SecretScanOptions(
        mode=mode,
        extra_rules=opts.extra_rules,
        disable_rules=opts.disable_rules,
        allow_patterns=opts.allow_patterns,
        max_depth=opts.max_depth,
    )


class MessageGuardEngine:
    """Stateful JSON-RPC 2.0 inspection engine for MCP transports and the stdio proxy."""

    def __init__(self, options: GuardOptions | Mapping[str, Any] | None = None) -> None:
        self._options = coerce_guard_options(options)
        self._path_options = resolve_effective_path_options(self._options)
        self._path_policy_active = has_active_path_policy(self._path_options)
        self._secret_options = resolve_effective_secret_options(self._options)
        self._egress_options = resolve_effective_egress_options(self._options)
        self._untrusted_options = resolve_effective_untrusted_options(self._options)
        self._tools_policy = coerce_tool_policy_options(self._options.tools)
        self._lane_policy = (
            coerce_lane_isolation_policy_options(self._options.lanes)
            if self._options.lanes is not None
            else None
        )
        self._has_tool_contracts = bool(
            self._tools_policy is not None
            and self._tools_policy.contracts
            and len(self._tools_policy.contracts) > 0
        )
        self._pending_requests: OrderedDict[JsonRpcId, _PendingRequestInfo] = OrderedDict()

    def _remember_pending(self, req_id: JsonRpcId, info: _PendingRequestInfo) -> None:
        if req_id in self._pending_requests:
            self._pending_requests.move_to_end(req_id)
        elif len(self._pending_requests) >= _MAX_PENDING_REQUESTS:
            self._pending_requests.popitem(last=False)
        self._pending_requests[req_id] = info

    def _block_inbound(
        self,
        message: Mapping[str, Any],
        rule_id: str,
        data: Any = _MISSING,
        *,
        category: ViolationCategory | None = None,
    ) -> InboundDecision:
        req_id = message.get("id")
        if _has_valid_request_id(req_id):
            err_obj = (
                create_blocked_jsonrpc_error(rule_id, data, category=category)
                if data is not _MISSING
                else create_blocked_jsonrpc_error(rule_id, category=category)
            )
            return InboundDecision(
                action="block",
                error_response={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": err_obj,
                },
            )
        return InboundDecision(action="drop")

    def _enforce_inbound_lane_isolation(
        self,
        message: Mapping[str, Any],
        method: str,
        tool_name: str | None,
        params: Mapping[str, Any] | None,
    ) -> InboundDecision | None:
        lane_policy = self._lane_policy
        if lane_policy is None or method in _PROTOCOL_EXEMPT_LANE_METHODS:
            return None

        resolved_sink = resolve_request_sink(
            lane_policy,
            {"method": method, "toolName": tool_name, "params": params},
        )
        env_map = lane_policy.env if lane_policy.env is not None else os.environ
        raw_env_policy_file = env_map.get("MCP_CORDON_LANE_POLICY_FILE")
        has_env_lane_policy_file = bool(
            lane_policy.use_env
            and isinstance(raw_env_policy_file, str)
            and raw_env_policy_file.strip()
        )
        if (
            resolved_sink is None
            and (
                (
                    method == "tools/call"
                    and tool_name is not None
                    and lane_policy.tool_sink_map is not None
                )
                or lane_policy.resolve_sink is not None
            )
            and lane_policy.sink is None
            and lane_policy.policy_file_path is None
            and not has_env_lane_policy_file
        ):
            return None

        lane_input = build_lane_check_input_from_mcp(resolved_sink, method, params)
        lane_res = check_lane_isolation(lane_input, lane_policy)
        if not lane_res.allowed:
            rule_id = lane_res.code or "LANE_ISOLATION_DENIED"
            emit_violation(
                self._options,
                rule_id=rule_id,
                category="lane",
                direction="inbound",
                action="blocked",
                method=method,
                tool_name=tool_name,
                match_count=1,
            )
            err_data: dict[str, Any] = {
                "allowed": False,
                "code": rule_id,
                "reason": lane_res.reason,
                "sink": lane_res.sink,
            }
            if lane_res.matched_path is not None:
                err_data["matchedPath"] = lane_res.matched_path
            return self._block_inbound(message, rule_id, err_data, category="lane")

        return None

    def _inspect_single_inbound(self, message: Any) -> InboundDecision:
        if not isinstance(message, dict):
            emit_violation(
                self._options,
                rule_id="invalid_message",
                category="tool",
                direction="inbound",
                action="blocked",
                match_count=1,
            )
            return InboundDecision(
                action="block",
                error_response={
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": create_blocked_jsonrpc_error(
                        "invalid_message", category="tool"
                    ),
                },
            )

        method = message.get("method")
        if not isinstance(method, str):
            # Inbound client->server JSON-RPC response (e.g. sampling/createMessage reply)
            if self._lane_policy is not None:
                response_params: dict[str, Any] = {}
                for field in ("result", "error", "params"):
                    if field in message and message[field] is not None:
                        response_params[field] = message[field]
                lane_decision = self._enforce_inbound_lane_isolation(
                    message, "jsonrpc/response", None, response_params
                )
                if lane_decision is not None:
                    return InboundDecision(action="drop")

            if self._secret_options is None:
                return InboundDecision(action="forward", message=message)

            mode = self._secret_options.mode
            updated_msg: dict[str, Any] | None = None

            for field in ("error", "result", "params"):
                if field in message and message[field] is not None:
                    scan_res = scan_value(message[field], self._secret_options)
                    if scan_res.matched:
                        if mode == "block":
                            _emit_secret_findings(
                                self._options, scan_res.findings, "inbound", "blocked"
                            )
                            return InboundDecision(action="drop")
                        if mode == "redact":
                            _emit_secret_findings(
                                self._options, scan_res.findings, "inbound", "redacted"
                            )
                            if updated_msg is None:
                                updated_msg = dict(message)
                            updated_msg[field] = scan_res.value
                        else:
                            _emit_secret_findings(
                                self._options, scan_res.findings, "inbound", "audited"
                            )

            return InboundDecision(action="forward", message=updated_msg or message)

        params = message.get("params") if isinstance(message.get("params"), dict) else None
        raw_tool_name = (
            params.get("name")
            if method == "tools/call" and params is not None and "name" in params
            else None
        )
        tool_name = (
            raw_tool_name
            if isinstance(raw_tool_name, str) and len(raw_tool_name) > 0
            else None
        )
        lane_checked = False

        # 1. tools/call enforcement
        if method == "tools/call":
            if isinstance(raw_tool_name, str) and len(raw_tool_name) > 0:
                tool_check = check_tool_policy(raw_tool_name, self._tools_policy)
                if not tool_check.allowed:
                    rule_id = tool_check.rule_id or "tool_denied"
                    emit_violation(
                        self._options,
                        rule_id=rule_id,
                        category="tool",
                        direction="inbound",
                        action="blocked",
                        method=method,
                        tool_name=tool_name,
                        match_count=1,
                    )
                    return self._block_inbound(message, rule_id, category="tool")
            else:
                if raw_tool_name == "":
                    empty_check = check_tool_policy("", self._tools_policy)
                    if not empty_check.allowed:
                        rule_id = empty_check.rule_id or "tool_denied"
                        emit_violation(
                            self._options,
                            rule_id=rule_id,
                            category="tool",
                            direction="inbound",
                            action="blocked",
                            method=method,
                            match_count=1,
                        )
                        return self._block_inbound(message, rule_id, category="tool")
                has_allow = bool(
                    self._tools_policy
                    and self._tools_policy.allow
                    and len(self._tools_policy.allow) > 0
                )
                has_deny = bool(
                    self._tools_policy
                    and self._tools_policy.deny
                    and len(self._tools_policy.deny) > 0
                )
                if has_allow or has_deny or self._has_tool_contracts:
                    rule_id = "tool_not_in_allowlist" if has_allow else "tool_invalid_name"
                    emit_violation(
                        self._options,
                        rule_id=rule_id,
                        category="tool",
                        direction="inbound",
                        action="blocked",
                        method=method,
                        match_count=1,
                    )
                    return self._block_inbound(message, rule_id, category="tool")

            raw_args = (
                params.get("arguments", _MISSING)
                if params is not None
                else _MISSING
            )
            args = None if raw_args is _MISSING else raw_args
            tool_contract = (
                resolve_tool_contract(tool_name, self._tools_policy)
                if self._has_tool_contracts and tool_name is not None
                else None
            )

            # 1a. Per-tool contract allowed_arg_keys check (fail-closed; explicit null fails closed)
            if (
                tool_contract is not None
                and tool_contract.allowed_arg_keys is not None
                and raw_args is not _MISSING
            ):
                key_check = check_allowed_arg_keys(raw_args, tool_contract.allowed_arg_keys)
                if not key_check.allowed:
                    if key_check.unknown_keys:
                        for unknown_key in key_check.unknown_keys:
                            emit_violation(
                                self._options,
                                rule_id="unknown_arg_key",
                                category="tool",
                                direction="inbound",
                                action="blocked",
                                method=method,
                                tool_name=tool_name,
                                field_path=unknown_key,
                                match_count=1,
                            )
                    else:
                        emit_violation(
                            self._options,
                            rule_id="unknown_arg_key",
                            category="tool",
                            direction="inbound",
                            action="blocked",
                            method=method,
                            tool_name=tool_name,
                            match_count=1,
                        )
                    return self._block_inbound(message, "unknown_arg_key", category="tool")

            # 1a-lane. Fail-closed repo-lane & sink isolation check (before forwarding / handler execution)
            lane_checked = True
            lane_decision = self._enforce_inbound_lane_isolation(
                message, method, tool_name, params
            )
            if lane_decision is not None:
                return lane_decision

            # 1b. Opt-in outbound URL / SSRF egress checks on arguments (contract overrides global)
            eff_tool_egress = (
                resolve_effective_egress_options_for_tool(
                    tool_contract, self._egress_options
                )
                if tool_contract is not None
                else self._egress_options
            )
            if eff_tool_egress is not None and args is not None:
                url_findings = inspect_value_urls(args, eff_tool_egress)
                if url_findings:
                    for f in url_findings:
                        emit_violation(
                            self._options,
                            rule_id=f.rule_id,
                            category="egress",
                            direction="inbound",
                            action="blocked",
                            method=method,
                            tool_name=tool_name,
                            field_path=f.field_path or None,
                            match_count=1,
                        )
                    return self._block_inbound(
                        message, url_findings[0].rule_id, category="egress"
                    )

            # 1c. Path confinement & excluded project checks on arguments (contract overrides global)
            eff_tool_paths = (
                resolve_effective_path_options_for_tool(
                    self._options, tool_contract, self._path_options
                )
                if tool_contract is not None
                else self._path_options
            )
            eff_tool_path_active = (
                has_active_path_policy(eff_tool_paths)
                if tool_contract is not None
                else self._path_policy_active
            )
            if eff_tool_path_active and args is not None:
                path_findings = inspect_value_paths(args, eff_tool_paths)
                if path_findings:
                    for f in path_findings:
                        emit_violation(
                            self._options,
                            rule_id=f.rule_id,
                            category=(
                                "project" if f.reason == "excluded_project" else "path"
                            ),
                            direction="inbound",
                            action="blocked",
                            method=method,
                            tool_name=tool_name,
                            field_path=f.field_path or None,
                            match_count=1,
                        )
                    first_path = path_findings[0]
                    return self._block_inbound(
                        message,
                        first_path.rule_id,
                        category=(
                            "project"
                            if first_path.reason == "excluded_project"
                            else "path"
                        ),
                    )

            if self._secret_options is not None and args is not None:
                mode = self._secret_options.mode
                scan_res = scan_value(args, self._secret_options)
                if scan_res.matched:
                    if mode == "block":
                        _emit_secret_findings(
                            self._options,
                            scan_res.findings,
                            "inbound",
                            "blocked",
                            method=method,
                            tool_name=tool_name,
                        )
                        return self._block_inbound(
                            message,
                            _first_secret_rule_id(scan_res.findings),
                            category="secret",
                        )
                    if mode == "redact":
                        _emit_secret_findings(
                            self._options,
                            scan_res.findings,
                            "inbound",
                            "redacted",
                            method=method,
                            tool_name=tool_name,
                        )
                        req_id = message.get("id")
                        if _has_valid_request_id(req_id):
                            self._remember_pending(
                                req_id,
                                _PendingRequestInfo(method=method, tool_name=tool_name),
                            )
                        return InboundDecision(
                            action="forward",
                            message={
                                **message,
                                "params": {
                                    **(params or {}),
                                    "arguments": scan_res.value,
                                },
                            },
                        )
                    _emit_secret_findings(
                        self._options,
                        scan_res.findings,
                        "inbound",
                        "audited",
                        method=method,
                        tool_name=tool_name,
                    )

        # 2. resources/read, resources/subscribe, resources/unsubscribe enforcement
        if (
            method in ("resources/read", "resources/subscribe", "resources/unsubscribe")
            and params is not None
            and isinstance(params.get("uri"), str)
        ):
            lane_checked = True
            lane_decision = self._enforce_inbound_lane_isolation(
                message, method, None, params
            )
            if lane_decision is not None:
                return lane_decision

            uri: str = params["uri"]
            uri_is_http = is_http_url_string(uri)
            uri_is_file = _is_file_uri(uri)

            # Opt-in egress validation for http(s):// URIs (closes paths.py https:// pass-through)
            if self._egress_options is not None and uri_is_http:
                url_check = check_outbound_url(uri, self._egress_options)
                if not url_check.allowed:
                    rule_id = url_check.rule_id or "egress_denied"
                    emit_violation(
                        self._options,
                        rule_id=rule_id,
                        category="egress",
                        direction="inbound",
                        action="blocked",
                        method=method,
                        field_path="uri",
                        match_count=1,
                    )
                    return self._block_inbound(message, rule_id, category="egress")

            if self._path_policy_active:
                check = check_path(uri, self._path_options)
                if not check.allowed:
                    rule_id = check.rule_id or "path_denied"
                    path_category: ViolationCategory = (
                        "project" if check.reason == "excluded_project" else "path"
                    )
                    emit_violation(
                        self._options,
                        rule_id=rule_id,
                        category=path_category,
                        direction="inbound",
                        action="blocked",
                        method=method,
                        field_path="uri",
                        match_count=1,
                    )
                    return self._block_inbound(
                        message, rule_id, category=path_category
                    )

            # Non-http(s) URIs fail closed under egress unless handled as local file: by paths
            if (
                self._egress_options is not None
                and not uri_is_http
                and not (self._path_policy_active and uri_is_file)
            ):
                url_check = check_outbound_url(uri, self._egress_options)
                if not url_check.allowed:
                    rule_id = url_check.rule_id or "egress_denied"
                    emit_violation(
                        self._options,
                        rule_id=rule_id,
                        category="egress",
                        direction="inbound",
                        action="blocked",
                        method=method,
                        field_path="uri",
                        match_count=1,
                    )
                    return self._block_inbound(message, rule_id, category="egress")

            if self._secret_options is not None:
                mode = self._secret_options.mode
                scan_res = scan_value(uri, self._secret_options)
                if scan_res.matched:
                    if mode == "block":
                        _emit_secret_findings(
                            self._options,
                            scan_res.findings,
                            "inbound",
                            "blocked",
                            method=method,
                        )
                        return self._block_inbound(
                            message,
                            _first_secret_rule_id(scan_res.findings),
                            category="secret",
                        )
                    if mode == "redact":
                        _emit_secret_findings(
                            self._options,
                            scan_res.findings,
                            "inbound",
                            "redacted",
                            method=method,
                        )
                        req_id = message.get("id")
                        if _has_valid_request_id(req_id):
                            redacted_uri = (
                                scan_res.value
                                if isinstance(scan_res.value, str)
                                else uri
                            )
                            self._remember_pending(
                                req_id,
                                _PendingRequestInfo(
                                    method=method, resource_uri=redacted_uri
                                ),
                            )
                        return InboundDecision(
                            action="forward",
                            message={
                                **message,
                                "params": {**params, "uri": scan_res.value},
                            },
                        )
                    _emit_secret_findings(
                        self._options,
                        scan_res.findings,
                        "inbound",
                        "audited",
                        method=method,
                    )

        # 3. prompts/get argument enforcement
        if (
            method == "prompts/get"
            and params is not None
            and params.get("arguments") is not None
        ):
            lane_checked = True
            lane_decision = self._enforce_inbound_lane_isolation(
                message, method, None, params
            )
            if lane_decision is not None:
                return lane_decision

            prompt_args = params["arguments"]
            if self._egress_options is not None:
                url_findings = inspect_value_urls(prompt_args, self._egress_options)
                if url_findings:
                    for f in url_findings:
                        emit_violation(
                            self._options,
                            rule_id=f.rule_id,
                            category="egress",
                            direction="inbound",
                            action="blocked",
                            method=method,
                            field_path=f.field_path or None,
                            match_count=1,
                        )
                    return self._block_inbound(
                        message, url_findings[0].rule_id, category="egress"
                    )

            if self._path_policy_active:
                path_findings = inspect_value_paths(prompt_args, self._path_options)
                if path_findings:
                    for f in path_findings:
                        emit_violation(
                            self._options,
                            rule_id=f.rule_id,
                            category=(
                                "project" if f.reason == "excluded_project" else "path"
                            ),
                            direction="inbound",
                            action="blocked",
                            method=method,
                            field_path=f.field_path or None,
                            match_count=1,
                        )
                    first_prompt_path = path_findings[0]
                    return self._block_inbound(
                        message,
                        first_prompt_path.rule_id,
                        category=(
                            "project"
                            if first_prompt_path.reason == "excluded_project"
                            else "path"
                        ),
                    )

            if self._secret_options is not None:
                mode = self._secret_options.mode
                scan_res = scan_value(prompt_args, self._secret_options)
                if scan_res.matched:
                    if mode == "block":
                        _emit_secret_findings(
                            self._options,
                            scan_res.findings,
                            "inbound",
                            "blocked",
                            method=method,
                        )
                        return self._block_inbound(
                            message,
                            _first_secret_rule_id(scan_res.findings),
                            category="secret",
                        )
                    if mode == "redact":
                        _emit_secret_findings(
                            self._options,
                            scan_res.findings,
                            "inbound",
                            "redacted",
                            method=method,
                        )
                        req_id = message.get("id")
                        if _has_valid_request_id(req_id):
                            self._remember_pending(
                                req_id, _PendingRequestInfo(method=method)
                            )
                        return InboundDecision(
                            action="forward",
                            message={
                                **message,
                                "params": {**params, "arguments": scan_res.value},
                            },
                        )
                    _emit_secret_findings(
                        self._options,
                        scan_res.findings,
                        "inbound",
                        "audited",
                        method=method,
                    )

        # 4. Fail-closed repo-lane isolation for any other non-exempt inbound method
        if not lane_checked:
            lane_decision = self._enforce_inbound_lane_isolation(
                message, method, tool_name, params
            )
            if lane_decision is not None:
                return lane_decision

        req_id = message.get("id")
        if _has_valid_request_id(req_id):
            res_uri = (
                params.get("uri")
                if method == "resources/read"
                and params is not None
                and isinstance(params.get("uri"), str)
                else None
            )
            self._remember_pending(
                req_id,
                _PendingRequestInfo(
                    method=method, tool_name=tool_name, resource_uri=res_uri
                ),
            )

        return InboundDecision(action="forward", message=message)

    def inspect_inbound(self, message: Any) -> InboundDecision:
        """Inspect an inbound JSON-RPC 2.0 single message or batch array."""
        if isinstance(message, list):
            if len(message) == 0 or len(message) > _MAX_BATCH_SIZE:
                emit_violation(
                    self._options,
                    rule_id="invalid_batch",
                    category="tool",
                    direction="inbound",
                    action="blocked",
                    match_count=1,
                )
                return InboundDecision(
                    action="block",
                    error_response={
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": create_blocked_jsonrpc_error(
                            "invalid_batch", category="tool"
                        ),
                    },
                )

            forwarded: list[dict[str, Any]] = []
            errors: list[dict[str, Any]] = []
            for item in message:
                decision = self._inspect_single_inbound(item)
                if (
                    decision.action == "forward"
                    and decision.message is not None
                    and not isinstance(decision.message, list)
                ):
                    forwarded.append(decision.message)
                elif (
                    decision.action == "block"
                    and decision.error_response is not None
                    and not isinstance(decision.error_response, list)
                ):
                    errors.append(decision.error_response)

            if not forwarded:
                if errors:
                    return InboundDecision(action="block", error_response=errors)
                return InboundDecision(action="drop")

            if errors:
                return InboundDecision(
                    action="forward", message=forwarded, error_response=errors
                )
            return InboundDecision(action="forward", message=forwarded)

        return self._inspect_single_inbound(message)

    def _inspect_single_outbound(self, message: Any) -> dict[str, Any]:
        if not isinstance(message, dict):
            emit_violation(
                self._options,
                rule_id="invalid_message",
                category="tool",
                direction="outbound",
                action="blocked",
                match_count=1,
            )
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": create_blocked_jsonrpc_error(
                    "invalid_message", category="tool"
                ),
            }

        has_response_field = "result" in message or "error" in message
        is_server_req_or_notif = isinstance(message.get("method"), str)

        pending: _PendingRequestInfo | None = None
        req_id = message.get("id")
        if has_response_field and not is_server_req_or_notif and _has_valid_request_id(req_id):
            pending = self._pending_requests.pop(req_id, None)

        ctx_method = (
            pending.method
            if pending is not None
            else (message["method"] if is_server_req_or_notif else None)
        )
        ctx_tool = pending.tool_name if pending is not None else None

        current_msg: dict[str, Any] = message

        # 1. Outbound JSON-RPC error payload: always scrub secrets when enabled.
        if "error" in current_msg and current_msg["error"] is not None:
            if self._secret_options is not None:
                scrub_res = scan_value(
                    current_msg["error"], _with_mode(self._secret_options, "redact")
                )
                if scrub_res.matched:
                    _emit_secret_findings(
                        self._options,
                        scrub_res.findings,
                        "error",
                        "redacted",
                        method=ctx_method,
                        tool_name=ctx_tool,
                    )
                    current_msg = {**current_msg, "error": scrub_res.value}

        # 2. Outbound JSON-RPC result payload
        if "result" in current_msg and current_msg["result"] is not None:
            current_result = current_msg["result"]
            is_tool_error = _is_tool_error_result(current_result)

            if self._secret_options is not None:
                mode = self._secret_options.mode
                direction: ViolationDirection = "error" if is_tool_error else "outbound"
                eff_mode = "redact" if (is_tool_error and mode == "audit") else mode
                scan_res = scan_value(
                    current_result, _with_mode(self._secret_options, eff_mode)
                )
                if scan_res.matched:
                    if eff_mode == "block":
                        _emit_secret_findings(
                            self._options,
                            scan_res.findings,
                            direction,
                            "blocked",
                            method=ctx_method,
                            tool_name=ctx_tool,
                        )
                        rule_id = _first_secret_rule_id(scan_res.findings)
                        if _has_valid_request_id(current_msg.get("id")):
                            return {
                                "jsonrpc": "2.0",
                                "id": current_msg["id"],
                                "error": create_blocked_jsonrpc_error(
                                    rule_id, category="secret"
                                ),
                            }
                        hint = resolve_recovery_hint(category="secret", rule_id=rule_id)
                        current_result = {
                            "isError": True,
                            "content": [
                                {
                                    "type": "text",
                                    "text": f"Blocked by mcp-cordon policy (rule: {sanitize_public_rule_id(rule_id)}). Recovery hint: {hint}",
                                }
                            ],
                        }
                    elif eff_mode == "redact":
                        _emit_secret_findings(
                            self._options,
                            scan_res.findings,
                            direction,
                            "redacted",
                            method=ctx_method,
                            tool_name=ctx_tool,
                        )
                        current_result = scan_res.value
                    else:
                        _emit_secret_findings(
                            self._options,
                            scan_res.findings,
                            direction,
                            "audited",
                            method=ctx_method,
                            tool_name=ctx_tool,
                        )

            outbound_contract = (
                resolve_tool_contract(ctx_tool, self._tools_policy)
                if self._has_tool_contracts and ctx_tool is not None
                else None
            )

            # 2a-untrusted. Opt-in outbound untrusted framing / injection scanning / block-high
            active_boundary_tag: str | None = None
            if (
                self._untrusted_options is not None
                or (
                    outbound_contract is not None
                    and outbound_contract.untrusted_output is not None
                )
            ):
                eff_untrusted = (
                    self._untrusted_options
                    if pending is not None and pending.method == "resources/read"
                    else resolve_effective_untrusted_options_for_tool(
                        ctx_tool,
                        self._options,
                        outbound_contract,
                        self._untrusted_options,
                    )
                )
                if eff_untrusted is not None:
                    if eff_untrusted.mode in ("frame", "block-high"):
                        active_boundary_tag = eff_untrusted.boundary_tag
                    untrusted_res = apply_untrusted_output_policy(
                        current_result,
                        eff_untrusted,
                        self._options,
                        self._secret_options,
                        method=pending.method if pending is not None else None,
                        tool_name=ctx_tool,
                        resource_uri=(
                            pending.resource_uri if pending is not None else None
                        ),
                    )
                    if untrusted_res.blocked:
                        rule_id = untrusted_res.rule_id or "pi_high_risk_injection"
                        block_cat: ViolationCategory = (
                            untrusted_res.block_category or "injection"
                        )
                        if _has_valid_request_id(current_msg.get("id")):
                            return {
                                "jsonrpc": "2.0",
                                "id": current_msg["id"],
                                "error": create_blocked_jsonrpc_error(
                                    rule_id, category=block_cat
                                ),
                            }
                        hint = resolve_recovery_hint(
                            category=block_cat, rule_id=rule_id
                        )
                        current_result = {
                            "isError": True,
                            "content": [
                                {
                                    "type": "text",
                                    "text": f"Blocked by mcp-cordon policy (rule: {sanitize_public_rule_id(rule_id)}). Recovery hint: {hint}",
                                }
                            ],
                        }
                    elif untrusted_res.modified:
                        current_result = untrusted_res.payload

            # 2b. Enforce max_response_bytes on non-exempt methods (contract overrides global; preserves intact envelopes)
            max_bytes = (
                outbound_contract.max_response_bytes
                if outbound_contract is not None
                and outbound_contract.max_response_bytes is not None
                else (
                    self._tools_policy.max_response_bytes
                    if self._tools_policy is not None
                    else None
                )
            )
            should_check_size = (
                max_bytes is not None
                and max_bytes > 0
                and (
                    pending is None
                    or pending.method not in _PROTOCOL_EXEMPT_SIZE_METHODS
                )
            )
            if should_check_size:
                on_oversize = (
                    outbound_contract.on_oversize
                    if outbound_contract is not None
                    and outbound_contract.on_oversize is not None
                    else (
                        self._tools_policy.on_oversize
                        if self._tools_policy is not None
                        else "truncate"
                    )
                )
                size_res = enforce_response_size(
                    current_result,
                    max_bytes,
                    on_oversize,
                    preserve_boundary_tag=active_boundary_tag,
                )
                if size_res.exceeded:
                    if size_res.action == "blocked":
                        emit_violation(
                            self._options,
                            rule_id="max_response_bytes",
                            category="size",
                            direction="outbound",
                            action="blocked",
                            method=ctx_method,
                            tool_name=ctx_tool,
                            match_count=1,
                        )
                        if _has_valid_request_id(current_msg.get("id")):
                            return {
                                "jsonrpc": "2.0",
                                "id": current_msg["id"],
                                "error": create_blocked_jsonrpc_error(
                                    "max_response_bytes", category="size"
                                ),
                            }
                        size_hint = resolve_recovery_hint(
                            category="size", rule_id="max_response_bytes"
                        )
                        current_result = {
                            "isError": True,
                            "content": [
                                {
                                    "type": "text",
                                    "text": f"Blocked by mcp-cordon policy (rule: max_response_bytes). Recovery hint: {size_hint}",
                                }
                            ],
                        }
                    else:
                        emit_violation(
                            self._options,
                            rule_id="max_response_bytes",
                            category="size",
                            direction="outbound",
                            action="truncated",
                            method=ctx_method,
                            tool_name=ctx_tool,
                            match_count=1,
                        )
                        current_result = size_res.payload

            if current_result is not current_msg["result"]:
                current_msg = {**current_msg, "result": current_result}

        # 3. Outbound notifications / server->client requests / dual-field params
        if (
            self._secret_options is not None
            and "params" in current_msg
            and current_msg["params"] is not None
        ):
            mode = self._secret_options.mode
            notif_method = (
                current_msg["method"]
                if isinstance(current_msg.get("method"), str)
                else ctx_method
            )
            scan_res = scan_value(current_msg["params"], self._secret_options)
            if scan_res.matched:
                if mode == "block":
                    _emit_secret_findings(
                        self._options,
                        scan_res.findings,
                        "outbound",
                        "blocked",
                        method=notif_method,
                        tool_name=ctx_tool,
                    )
                    rule_id = _first_secret_rule_id(scan_res.findings)
                    hint = resolve_recovery_hint(category="secret", rule_id=rule_id)
                    notice = f"Blocked by mcp-cordon policy (rule: {sanitize_public_rule_id(rule_id)}). Recovery hint: {hint}"
                    if current_msg.get("method") == "notifications/message":
                        raw_params = current_msg["params"]
                        raw_level = (
                            raw_params.get("level")
                            if isinstance(raw_params, Mapping)
                            else None
                        )
                        level = (
                            raw_level
                            if isinstance(raw_level, str)
                            and raw_level in _MCP_LOG_LEVELS
                            else "error"
                        )
                        current_msg = {
                            **current_msg,
                            "params": {"level": level, "data": notice},
                        }
                    else:
                        current_msg = {
                            **current_msg,
                            "params": {"blocked": True, "message": notice},
                        }
                elif mode == "redact":
                    _emit_secret_findings(
                        self._options,
                        scan_res.findings,
                        "outbound",
                        "redacted",
                        method=notif_method,
                        tool_name=ctx_tool,
                    )
                    current_msg = {**current_msg, "params": scan_res.value}
                else:
                    _emit_secret_findings(
                        self._options,
                        scan_res.findings,
                        "outbound",
                        "audited",
                        method=notif_method,
                        tool_name=ctx_tool,
                    )

        return current_msg

    def inspect_outbound(self, message: Any) -> Any:
        """Inspect an outbound JSON-RPC 2.0 single message or batch array."""
        if isinstance(message, list):
            if len(message) == 0 or len(message) > _MAX_BATCH_SIZE:
                emit_violation(
                    self._options,
                    rule_id="invalid_batch",
                    category="tool",
                    direction="outbound",
                    action="blocked",
                    match_count=1,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": create_blocked_jsonrpc_error(
                        "invalid_batch", category="tool"
                    ),
                }
            return [self._inspect_single_outbound(item) for item in message]

        return self._inspect_single_outbound(message)

    def scrub_error(self, error: BaseException) -> BaseException:
        if self._secret_options is None:
            return error
        res = scan_value(error, _with_mode(self._secret_options, "redact"))
        if res.matched:
            _emit_secret_findings(self._options, res.findings, "error", "redacted")
            return res.value
        return error

    def scrub_unknown_error(self, error: Any) -> BaseException:
        if isinstance(error, BaseException):
            return self.scrub_error(error)
        if self._secret_options is None:
            return Exception(_safe_format_value_for_error(error))
        res = scan_value(error, _with_mode(self._secret_options, "redact"))
        if res.matched:
            _emit_secret_findings(self._options, res.findings, "error", "redacted")
            return Exception(_safe_format_value_for_error(res.value))
        return Exception(_safe_format_value_for_error(error))


def create_message_guard(
    options: GuardOptions | Mapping[str, Any] | None = None,
    *,
    secrets: SecretScanOptions | Mapping[str, Any] | Literal[False] | None = None,
    paths: PathPolicyOptions | Mapping[str, Any] | Literal[False] | None = None,
    exclude_projects: Sequence[str] | None = None,
    tools: ToolPolicyOptions | Mapping[str, Any] | None = None,
    egress: OutboundUrlPolicy | Mapping[str, Any] | Literal[False] | None = None,
    untrusted: UntrustedGuardOptions | Mapping[str, Any] | Literal[False] | None = None,
    lanes: LaneIsolationPolicyOptions | Mapping[str, Any] | None = None,
    on_violation: Callable[[ViolationEvent], Any] | None = None,
) -> MessageGuardEngine:
    """Create a stateful JSON-RPC 2.0 message inspection engine."""
    base = coerce_guard_options(options)
    merged = GuardOptions(
        secrets=secrets if secrets is not None else base.secrets,
        paths=paths if paths is not None else base.paths,
        exclude_projects=(
            exclude_projects if exclude_projects is not None else base.exclude_projects
        ),
        tools=tools if tools is not None else base.tools,
        egress=egress if egress is not None else base.egress,
        untrusted=untrusted if untrusted is not None else base.untrusted,
        lanes=lanes if lanes is not None else base.lanes,
        on_violation=on_violation if on_violation is not None else base.on_violation,
    )
    return MessageGuardEngine(merged)


def _resolve_guard_tool_options(
    options: GuardToolOptions | GuardOptions | Mapping[str, Any] | None,
    *,
    secrets: SecretScanOptions | Mapping[str, Any] | Literal[False] | None,
    paths: PathPolicyOptions | Mapping[str, Any] | Literal[False] | None,
    exclude_projects: Sequence[str] | None,
    tools: ToolPolicyOptions | Mapping[str, Any] | None,
    egress: OutboundUrlPolicy | Mapping[str, Any] | Literal[False] | None,
    untrusted: UntrustedGuardOptions | Mapping[str, Any] | Literal[False] | None,
    lanes: LaneIsolationPolicyOptions | Mapping[str, Any] | None,
    on_violation: Callable[[ViolationEvent], Any] | None,
    on_block: OnBlockMode | Literal["throw"] | None,
) -> GuardToolOptions:
    base = coerce_guard_options(options)
    raw_on_block: Any = "raise"
    if isinstance(options, GuardToolOptions):
        raw_on_block = options.on_block
    elif isinstance(options, Mapping):
        raw_on_block = options.get("on_block", options.get("onBlock", "raise"))

    if on_block is not None:
        raw_on_block = on_block
    if raw_on_block == "throw":
        raw_on_block = "raise"
    if raw_on_block not in ("raise", "mcp-error"):
        raise ValueError(
            f"Invalid on_block {raw_on_block!r}. Expected 'raise' or 'mcp-error'."
        )

    return GuardToolOptions(
        secrets=secrets if secrets is not None else base.secrets,
        paths=paths if paths is not None else base.paths,
        exclude_projects=(
            exclude_projects if exclude_projects is not None else base.exclude_projects
        ),
        tools=tools if tools is not None else base.tools,
        egress=egress if egress is not None else base.egress,
        untrusted=untrusted if untrusted is not None else base.untrusted,
        lanes=lanes if lanes is not None else base.lanes,
        on_violation=on_violation if on_violation is not None else base.on_violation,
        on_block=raw_on_block,
    )


def guard_tool(
    name: str | Callable[..., Any] | None = None,
    handler: Callable[..., Any] | None = None,
    options: GuardToolOptions | GuardOptions | Mapping[str, Any] | None = None,
    *,
    secrets: SecretScanOptions | Mapping[str, Any] | Literal[False] | None = None,
    paths: PathPolicyOptions | Mapping[str, Any] | Literal[False] | None = None,
    exclude_projects: Sequence[str] | None = None,
    tools: ToolPolicyOptions | Mapping[str, Any] | None = None,
    egress: OutboundUrlPolicy | Mapping[str, Any] | Literal[False] | None = None,
    untrusted: UntrustedGuardOptions | Mapping[str, Any] | Literal[False] | None = None,
    lanes: LaneIsolationPolicyOptions | Mapping[str, Any] | None = None,
    on_violation: Callable[[ViolationEvent], Any] | None = None,
    on_block: OnBlockMode | Literal["throw"] | None = None,
) -> Any:
    """Wrap a sync or async MCP tool handler with fail-closed security middleware.

    Supports both decorator usage (`@guard_tool(...)`, `@guard_tool`) and direct calls
    (`guard_tool("my_tool", fn, options)`). Preserves wrapped function signatures via
    `functools.wraps` so FastMCP and official `mcp` Python SDK schema introspection
    continue to work seamlessly.
    """
    # Support bare `@guard_tool` decorator without parentheses.
    if callable(name) and handler is None:
        fn = name
        tool_name_opt: str | None = None
        direct_handler: Callable[..., Any] | None = fn
    elif isinstance(name, str) or name is None:
        tool_name_opt = name
        direct_handler = handler
    else:
        raise TypeError("name must be a tool name string, callable, or None.")

    resolved_opts = _resolve_guard_tool_options(
        options,
        secrets=secrets,
        paths=paths,
        exclude_projects=exclude_projects,
        tools=tools,
        egress=egress,
        untrusted=untrusted,
        lanes=lanes,
        on_violation=on_violation,
        on_block=on_block,
    )
    global_path_options = resolve_effective_path_options(resolved_opts)
    global_egress_options = resolve_effective_egress_options(resolved_opts)
    global_untrusted_options = resolve_effective_untrusted_options(resolved_opts)
    secret_options = resolve_effective_secret_options(resolved_opts)
    tools_policy = coerce_tool_policy_options(resolved_opts.tools)
    lane_policy = (
        coerce_lane_isolation_policy_options(resolved_opts.lanes)
        if resolved_opts.lanes is not None
        else None
    )
    eff_on_block = resolved_opts.on_block

    def _handle_block(
        rule_id: str,
        category: ViolationCategory,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        hint = resolve_recovery_hint(category=category, rule_id=rule_id)
        if eff_on_block == "mcp-error":
            return {
                "isError": True,
                "content": [
                    {
                        "type": "text",
                        "text": f"Blocked by mcp-cordon policy (rule: {sanitize_public_rule_id(rule_id)}). Recovery hint: {hint}",
                    }
                ],
            }
        raise McpCordonError(rule_id, category, details, recovery_hint=hint)

    def _wrap(fn: F) -> F:
        eff_name = (
            tool_name_opt
            if tool_name_opt is not None
            else (getattr(fn, "__name__", None) or type(fn).__name__)
        )
        tool_contract = resolve_tool_contract(eff_name, tools_policy)
        path_options = resolve_effective_path_options_for_tool(
            resolved_opts, tool_contract, global_path_options
        )
        path_policy_active = has_active_path_policy(path_options)
        egress_options = resolve_effective_egress_options_for_tool(
            tool_contract, global_egress_options
        )
        untrusted_options = resolve_effective_untrusted_options_for_tool(
            eff_name, resolved_opts, tool_contract, global_untrusted_options
        )
        try:
            sig: inspect.Signature | None = inspect.signature(fn)
        except (TypeError, ValueError):
            sig = None

        def _pre_call(
            call_args: tuple[Any, ...], call_kwargs: dict[str, Any]
        ) -> tuple[bool, Any, tuple[Any, ...], dict[str, Any]]:
            # 1. Tool allow/deny check
            tool_check = check_tool_policy(eff_name, tools_policy)
            if not tool_check.allowed:
                rule_id = tool_check.rule_id or "tool_denied"
                emit_violation(
                    resolved_opts,
                    rule_id=rule_id,
                    category="tool",
                    direction="inbound",
                    action="blocked",
                    method="tools/call",
                    tool_name=eff_name or None,
                    match_count=1,
                )
                return (True, _handle_block(rule_id, "tool"), call_args, call_kwargs)

            bound: inspect.BoundArguments | None = None
            if sig is not None:
                try:
                    bound = sig.bind(*call_args, **call_kwargs)
                except TypeError:
                    bound = None

            inspect_target: Any = (
                dict(bound.arguments)
                if bound is not None
                else {"args": call_args, "kwargs": call_kwargs}
            )
            has_input = bool(call_args or call_kwargs)

            # 1b. Per-tool contract allowed_arg_keys check (fail-closed)
            if (
                tool_contract is not None
                and tool_contract.allowed_arg_keys is not None
                and has_input
            ):
                allowed_set = set(tool_contract.allowed_arg_keys)
                arg_map: Any
                if bound is not None and sig is not None:
                    flat_args: dict[str, Any] = {}
                    for param_name, param_val in bound.arguments.items():
                        param_obj = sig.parameters.get(param_name)
                        if (
                            param_obj is not None
                            and param_obj.kind == inspect.Parameter.VAR_KEYWORD
                            and isinstance(param_val, Mapping)
                        ):
                            for kw_k, kw_v in param_val.items():
                                flat_args[str(kw_k)] = kw_v
                        else:
                            flat_args[param_name] = param_val
                    # Support single-dict handler style: def handler(args: dict) -> ...
                    if (
                        len(flat_args) == 1
                        and not call_kwargs
                        and len(call_args) == 1
                        and isinstance(call_args[0], Mapping)
                        and next(iter(flat_args.keys())) not in allowed_set
                    ):
                        arg_map = call_args[0]
                    else:
                        arg_map = flat_args
                elif len(call_args) == 1 and not call_kwargs and isinstance(call_args[0], Mapping):
                    arg_map = call_args[0]
                elif not call_args:
                    arg_map = call_kwargs
                else:
                    arg_map = call_args

                key_check = check_allowed_arg_keys(
                    arg_map, tool_contract.allowed_arg_keys
                )
                if not key_check.allowed:
                    if key_check.unknown_keys:
                        for unknown_key in key_check.unknown_keys:
                            emit_violation(
                                resolved_opts,
                                rule_id="unknown_arg_key",
                                category="tool",
                                direction="inbound",
                                action="blocked",
                                method="tools/call",
                                tool_name=eff_name or None,
                                field_path=unknown_key,
                                match_count=1,
                            )
                    else:
                        emit_violation(
                            resolved_opts,
                            rule_id="unknown_arg_key",
                            category="tool",
                            direction="inbound",
                            action="blocked",
                            method="tools/call",
                            tool_name=eff_name or None,
                            match_count=1,
                        )
                    return (
                        True,
                        _handle_block("unknown_arg_key", "tool"),
                        call_args,
                        call_kwargs,
                    )

            # 1c. Fail-closed repo-lane & sink isolation check (before handler execution)
            if lane_policy is not None:
                if (
                    len(call_args) == 1
                    and not call_kwargs
                    and isinstance(call_args[0], Mapping)
                ):
                    combined_lane_args: Any = call_args[0]
                elif bound is not None:
                    flat_lane: dict[str, Any] = {}
                    for p_name, p_val in bound.arguments.items():
                        p_obj = sig.parameters.get(p_name) if sig is not None else None
                        if (
                            p_obj is not None
                            and p_obj.kind == inspect.Parameter.VAR_KEYWORD
                            and isinstance(p_val, Mapping)
                        ):
                            for kw_k, kw_v in p_val.items():
                                flat_lane[str(kw_k)] = kw_v
                        elif (
                            p_obj is not None
                            and p_obj.kind == inspect.Parameter.VAR_POSITIONAL
                            and isinstance(p_val, tuple)
                        ):
                            if len(p_val) == 1 and isinstance(p_val[0], Mapping) and not flat_lane:
                                flat_lane.update(p_val[0])
                            else:
                                flat_lane[p_name] = p_val
                        else:
                            flat_lane[p_name] = p_val
                    combined_lane_args = flat_lane if flat_lane else None
                elif not call_args and call_kwargs:
                    combined_lane_args = call_kwargs
                elif has_input:
                    combined_lane_args = {"args": call_args, "kwargs": call_kwargs}
                else:
                    combined_lane_args = None

                resolved_sink = resolve_request_sink(
                    lane_policy,
                    {
                        "method": "tools/call",
                        "toolName": eff_name,
                        "params": (
                            {"name": eff_name, "arguments": combined_lane_args}
                            if combined_lane_args is not None
                            else {"name": eff_name}
                        ),
                    },
                )
                env_map = (
                    lane_policy.env if lane_policy.env is not None else os.environ
                )
                raw_env_pol = env_map.get("MCP_CORDON_LANE_POLICY_FILE")
                has_env_pol = bool(
                    lane_policy.use_env
                    and isinstance(raw_env_pol, str)
                    and raw_env_pol.strip()
                )
                skip_unmapped = (
                    resolved_sink is None
                    and (
                        lane_policy.tool_sink_map is not None
                        or lane_policy.resolve_sink is not None
                    )
                    and lane_policy.sink is None
                    and lane_policy.policy_file_path is None
                    and not has_env_pol
                )

                if not skip_unmapped:
                    lane_inp = (
                        build_lane_check_input_from_mcp(
                            resolved_sink, "tools/call", None, combined_lane_args
                        )
                        if combined_lane_args is not None
                        else build_lane_check_input_from_mcp(
                            resolved_sink, "tools/call", None
                        )
                    )
                    lane_res = check_lane_isolation(lane_inp, lane_policy)
                    if not lane_res.allowed:
                        rule_id = lane_res.code or "LANE_ISOLATION_DENIED"
                        emit_violation(
                            resolved_opts,
                            rule_id=rule_id,
                            category="lane",
                            direction="inbound",
                            action="blocked",
                            method="tools/call",
                            tool_name=eff_name or None,
                            match_count=1,
                        )
                        details: dict[str, Any] = {
                            "allowed": False,
                            "code": rule_id,
                            "reason": lane_res.reason,
                            "sink": lane_res.sink,
                        }
                        if lane_res.matched_path is not None:
                            details["matchedPath"] = lane_res.matched_path
                        return (
                            True,
                            _handle_block(rule_id, "lane", details),
                            call_args,
                            call_kwargs,
                        )

            # 2a. Inbound opt-in egress URL / SSRF checks
            if egress_options is not None and has_input:
                url_findings = inspect_value_urls(inspect_target, egress_options)
                if url_findings:
                    for f in url_findings:
                        emit_violation(
                            resolved_opts,
                            rule_id=f.rule_id,
                            category="egress",
                            direction="inbound",
                            action="blocked",
                            method="tools/call",
                            tool_name=eff_name or None,
                            field_path=f.field_path or None,
                            match_count=1,
                        )
                    return (
                        True,
                        _handle_block(url_findings[0].rule_id, "egress"),
                        call_args,
                        call_kwargs,
                    )

            # 2b. Inbound path & excluded project checks
            if path_policy_active and has_input:
                path_findings = inspect_value_paths(inspect_target, path_options)
                if path_findings:
                    for f in path_findings:
                        emit_violation(
                            resolved_opts,
                            rule_id=f.rule_id,
                            category=(
                                "project" if f.reason == "excluded_project" else "path"
                            ),
                            direction="inbound",
                            action="blocked",
                            method="tools/call",
                            tool_name=eff_name or None,
                            field_path=f.field_path or None,
                            match_count=1,
                        )
                    first = path_findings[0]
                    return (
                        True,
                        _handle_block(
                            first.rule_id,
                            "project" if first.reason == "excluded_project" else "path",
                        ),
                        call_args,
                        call_kwargs,
                    )

            # 3. Inbound secret checks
            fwd_args = call_args
            fwd_kwargs = call_kwargs
            if secret_options is not None and has_input:
                mode = secret_options.mode
                scan_res = scan_value(inspect_target, secret_options)
                if scan_res.matched:
                    if mode == "block":
                        _emit_secret_findings(
                            resolved_opts,
                            scan_res.findings,
                            "inbound",
                            "blocked",
                            method="tools/call",
                            tool_name=eff_name or None,
                        )
                        return (
                            True,
                            _handle_block(
                                _first_secret_rule_id(scan_res.findings), "secret"
                            ),
                            call_args,
                            call_kwargs,
                        )
                    if mode == "redact":
                        _emit_secret_findings(
                            resolved_opts,
                            scan_res.findings,
                            "inbound",
                            "redacted",
                            method="tools/call",
                            tool_name=eff_name or None,
                        )
                        if bound is not None and isinstance(scan_res.value, dict):
                            for k, v in scan_res.value.items():
                                bound.arguments[k] = v
                            fwd_args = bound.args
                            fwd_kwargs = bound.kwargs
                        elif isinstance(scan_res.value, dict):
                            fwd_args = tuple(scan_res.value.get("args", call_args))
                            fwd_kwargs = dict(scan_res.value.get("kwargs", call_kwargs))
                    else:
                        _emit_secret_findings(
                            resolved_opts,
                            scan_res.findings,
                            "inbound",
                            "audited",
                            method="tools/call",
                            tool_name=eff_name or None,
                        )

            return (False, None, fwd_args, fwd_kwargs)

        def _scrub_raised(err: BaseException) -> BaseException:
            if secret_options is not None:
                scrub_res = scan_value(err, _with_mode(secret_options, "redact"))
                if scrub_res.matched:
                    _emit_secret_findings(
                        resolved_opts,
                        scrub_res.findings,
                        "error",
                        "redacted",
                        method="tools/call",
                        tool_name=eff_name or None,
                    )
                    if isinstance(scrub_res.value, BaseException):
                        return scrub_res.value
            return err

        def _post_call(result: Any) -> Any:
            # 5. Outbound secret checks
            if secret_options is not None and result is not None:
                mode = secret_options.mode
                is_tool_error = _is_tool_error_result(result)
                direction: ViolationDirection = "error" if is_tool_error else "outbound"
                # Always scrub secrets on isError tool results even in audit mode.
                eff_mode = "redact" if (is_tool_error and mode == "audit") else mode
                scan_res = scan_value(result, _with_mode(secret_options, eff_mode))
                if scan_res.matched:
                    if eff_mode == "block":
                        _emit_secret_findings(
                            resolved_opts,
                            scan_res.findings,
                            direction,
                            "blocked",
                            method="tools/call",
                            tool_name=eff_name or None,
                        )
                        return _handle_block(
                            _first_secret_rule_id(scan_res.findings), "secret"
                        )
                    if eff_mode == "redact":
                        _emit_secret_findings(
                            resolved_opts,
                            scan_res.findings,
                            direction,
                            "redacted",
                            method="tools/call",
                            tool_name=eff_name or None,
                        )
                        result = scan_res.value
                    else:
                        _emit_secret_findings(
                            resolved_opts,
                            scan_res.findings,
                            direction,
                            "audited",
                            method="tools/call",
                            tool_name=eff_name or None,
                        )

            # 5b. Outbound opt-in untrusted framing / injection scanning / block-high
            active_boundary_tag: str | None = None
            if untrusted_options is not None and result is not None:
                if untrusted_options.mode in ("frame", "block-high"):
                    active_boundary_tag = untrusted_options.boundary_tag
                untrusted_res = apply_untrusted_output_policy(
                    result,
                    untrusted_options,
                    resolved_opts,
                    secret_options,
                    method="tools/call",
                    tool_name=eff_name or None,
                    allow_plain_string=True,
                )
                if untrusted_res.blocked:
                    return _handle_block(
                        untrusted_res.rule_id or "pi_high_risk_injection",
                        untrusted_res.block_category or "injection",
                    )
                if untrusted_res.modified:
                    result = untrusted_res.payload

            # 6. Outbound max_response_bytes enforcement (contract overrides global; preserves intact envelopes)
            max_bytes = (
                tool_contract.max_response_bytes
                if tool_contract is not None
                and tool_contract.max_response_bytes is not None
                else (
                    tools_policy.max_response_bytes
                    if tools_policy is not None
                    else None
                )
            )
            if max_bytes is not None and max_bytes > 0 and result is not None:
                on_oversize = (
                    tool_contract.on_oversize
                    if tool_contract is not None
                    and tool_contract.on_oversize is not None
                    else (
                        tools_policy.on_oversize
                        if tools_policy is not None
                        else "truncate"
                    )
                )
                size_res = enforce_response_size(
                    result,
                    max_bytes,
                    on_oversize,
                    preserve_boundary_tag=active_boundary_tag,
                )
                if size_res.exceeded:
                    if size_res.action == "blocked":
                        emit_violation(
                            resolved_opts,
                            rule_id="max_response_bytes",
                            category="size",
                            direction="outbound",
                            action="blocked",
                            method="tools/call",
                            tool_name=eff_name or None,
                            match_count=1,
                        )
                        return _handle_block("max_response_bytes", "size")
                    emit_violation(
                        resolved_opts,
                        rule_id="max_response_bytes",
                        category="size",
                        direction="outbound",
                        action="truncated",
                        method="tools/call",
                        tool_name=eff_name or None,
                        match_count=1,
                    )
                    result = size_res.payload

            return result

        is_async_fn = inspect.iscoroutinefunction(fn) or (
            not inspect.isfunction(fn)
            and not inspect.ismethod(fn)
            and inspect.iscoroutinefunction(getattr(fn, "__call__", None))
        )

        if is_async_fn:

            @functools.wraps(fn)
            async def async_wrapper(*call_args: Any, **call_kwargs: Any) -> Any:
                blocked, block_val, fwd_args, fwd_kwargs = _pre_call(
                    call_args, call_kwargs
                )
                if blocked:
                    return block_val
                to_raise: BaseException | None = None
                try:
                    result = await fn(*fwd_args, **fwd_kwargs)
                except BaseException as err:
                    scrubbed = _scrub_raised(err)
                    if scrubbed is err:
                        raise
                    to_raise = scrubbed
                if to_raise is not None:
                    raise to_raise
                return _post_call(result)

            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(fn)
        def sync_wrapper(*call_args: Any, **call_kwargs: Any) -> Any:
            blocked, block_val, fwd_args, fwd_kwargs = _pre_call(call_args, call_kwargs)
            if blocked:
                return block_val
            to_raise: BaseException | None = None
            try:
                result = fn(*fwd_args, **fwd_kwargs)
            except BaseException as err:
                scrubbed = _scrub_raised(err)
                if scrubbed is err:
                    raise
                to_raise = scrubbed
            if to_raise is not None:
                raise to_raise
            if inspect.isawaitable(result):
                async def _await_and_post(awaitable: Any) -> Any:
                    to_raise_inner: BaseException | None = None
                    try:
                        awaited = await awaitable
                    except BaseException as err:
                        scrubbed = _scrub_raised(err)
                        if scrubbed is err:
                            raise
                        to_raise_inner = scrubbed
                    if to_raise_inner is not None:
                        raise to_raise_inner
                    return _post_call(awaited)

                return _await_and_post(result)
            return _post_call(result)

        return sync_wrapper  # type: ignore[return-value]

    if direct_handler is not None:
        return _wrap(direct_handler)
    return _wrap
