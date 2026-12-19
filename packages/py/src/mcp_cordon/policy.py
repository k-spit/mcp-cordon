"""Tool allow/deny policy, UTF-8-safe response size caps, and zero-secret violation telemetry."""

from __future__ import annotations

import collections.abc
import dataclasses
import decimal
import enum
import functools
import json
import os
import re
import sys
import types
import uuid
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from typing import Any, Callable, Generic, Literal, Mapping, Sequence, TypeVar

from .paths import PathPolicyOptions, coerce_path_policy_options
from .secrets import SecretScanOptions, coerce_secret_scan_options, redact_text

MCP_CORDON_BLOCKED_CODE = -32001

ViolationCategory = Literal[
    "secret", "path", "project", "tool", "size", "egress", "download", "injection"
]
ViolationDirection = Literal["inbound", "outbound", "error"]
ViolationAction = Literal["blocked", "redacted", "truncated", "audited"]
OversizeAction = Literal["truncate", "block"]

T = TypeVar("T")

_REGEX_META_RE = re.compile(r"[.+^${}()|[\]\\]")
_FULL_MATCH_RE = re.compile(r"\A.*\Z", re.DOTALL)
_MAX_JSONABLE_DEPTH = 64


def _match_tool_glob(text: str, pattern: str) -> bool:
    """Linear-time O(N*M) worst-case wildcard matcher for `*` and `?` (including `\\n`)."""
    ti = 0
    pi = 0
    t_len = len(text)
    p_len = len(pattern)
    star_idx = -1
    match_idx = 0

    while ti < t_len:
        if pi < p_len and (pattern[pi] == "?" or pattern[pi] == text[ti]):
            ti += 1
            pi += 1
        elif pi < p_len and pattern[pi] == "*":
            star_idx = pi
            match_idx = ti
            pi += 1
        elif star_idx != -1:
            pi = star_idx + 1
            match_idx += 1
            ti = match_idx
        else:
            return False

    while pi < p_len and pattern[pi] == "*":
        pi += 1
    return pi == p_len


class _LinearToolGlobPattern:
    """Linear-time tool-name glob matcher with a `re.Pattern`-compatible API."""

    __slots__ = ("pattern", "flags", "_collapsed")

    def __init__(self, raw_pattern: str) -> None:
        collapsed = re.sub(r"\*+", "*", raw_pattern)
        parts: list[str] = [r"\A"]
        for ch in collapsed:
            if ch == "*":
                parts.append(".*")
            elif ch == "?":
                parts.append(".")
            elif _REGEX_META_RE.match(ch):
                parts.append("\\" + ch)
            else:
                parts.append(ch)
        parts.append(r"\Z")
        self.pattern = "".join(parts)
        self.flags = re.DOTALL
        self._collapsed = collapsed

    def search(
        self, string: str, pos: int = 0, endpos: int | None = None
    ) -> re.Match[str] | None:
        end = len(string) if endpos is None else min(endpos, len(string))
        start = max(0, pos)
        target = string[start:end] if (start != 0 or end != len(string)) else string
        if not _match_tool_glob(target, self._collapsed):
            return None
        return _FULL_MATCH_RE.match(string, start, end)

    match = search
    fullmatch = search

    def __repr__(self) -> str:
        return f"tool_glob_to_regex({self.pattern!r}, flags={self.flags!r})"


@dataclass(frozen=True)
class ViolationEvent:
    """Zero-secret telemetry event emitted whenever mcp-cordon detects or enforces a rule.

    Strictly never contains raw secret strings or matched credential material.
    """

    rule_id: str
    category: ViolationCategory
    direction: ViolationDirection
    action: ViolationAction
    match_count: int
    timestamp: str
    method: str | None = None
    tool_name: str | None = None
    field_path: str | None = None


@dataclass(frozen=True)
class ToolPolicyOptions:
    allow: Sequence[str] | None = None
    deny: Sequence[str] | None = None
    max_response_bytes: int | None = None
    on_oversize: OversizeAction = "truncate"


@dataclass(frozen=True)
class GuardOptions:
    secrets: SecretScanOptions | Mapping[str, Any] | Literal[False] | None = None
    paths: PathPolicyOptions | Mapping[str, Any] | Literal[False] | None = None
    exclude_projects: Sequence[str] | None = None
    tools: ToolPolicyOptions | Mapping[str, Any] | None = None
    on_violation: Callable[[ViolationEvent], Any] | None = None


@dataclass(frozen=True)
class ToolPolicyCheckResult:
    allowed: bool
    rule_id: str | None = None


@dataclass(frozen=True)
class OversizeCheckResult(Generic[T]):
    exceeded: bool
    byte_length: int
    payload: T
    action: Literal["truncated", "blocked"] | None = None


def coerce_tool_policy_options(
    policy: ToolPolicyOptions | Mapping[str, Any] | None,
) -> ToolPolicyOptions | None:
    if policy is None:
        return None
    if isinstance(policy, ToolPolicyOptions):
        return policy
    if not isinstance(policy, Mapping):
        raise TypeError("tools policy must be a ToolPolicyOptions, mapping, or None.")

    raw_allow = policy.get("allow")
    raw_deny = policy.get("deny")
    raw_max = policy.get("max_response_bytes", policy.get("maxResponseBytes"))
    raw_oversize = policy.get("on_oversize", policy.get("onOversize", "truncate"))
    if raw_oversize not in ("truncate", "block"):
        raise ValueError(
            f"Invalid on_oversize {raw_oversize!r}. Expected 'truncate' or 'block'."
        )

    return ToolPolicyOptions(
        allow=tuple(raw_allow) if raw_allow is not None else None,
        deny=tuple(raw_deny) if raw_deny is not None else None,
        max_response_bytes=int(raw_max) if raw_max is not None else None,
        on_oversize=raw_oversize,
    )


def coerce_guard_options(
    options: GuardOptions | Mapping[str, Any] | None = None,
) -> GuardOptions:
    if options is None:
        return GuardOptions()
    if isinstance(options, GuardOptions):
        return options
    if not isinstance(options, Mapping):
        raise TypeError("options must be a GuardOptions, mapping, or None.")

    raw_secrets = options.get("secrets", None)
    raw_paths = options.get("paths", None)
    raw_excl = options.get("exclude_projects", options.get("excludeProjects"))
    raw_tools = options.get("tools", None)
    raw_on_violation = options.get("on_violation", options.get("onViolation"))

    return GuardOptions(
        secrets=raw_secrets,
        paths=raw_paths,
        exclude_projects=tuple(raw_excl) if raw_excl is not None else None,
        tools=coerce_tool_policy_options(raw_tools),
        on_violation=raw_on_violation,
    )


@functools.lru_cache(maxsize=512)
def tool_glob_to_regex(pattern: str) -> _LinearToolGlobPattern:
    """Compile a tool-name glob (supporting `*` and `?`) into a ReDoS-safe linear-time matcher.

    Strictly anchored with `\\A...\\Z` and matches newlines across `*` and `?`.
    """
    return _LinearToolGlobPattern(pattern)


def check_tool_policy(
    tool_name: Any,
    policy: ToolPolicyOptions | Mapping[str, Any] | None = None,
) -> ToolPolicyCheckResult:
    """Check whether a tool name is permitted by the configured allow/deny policy.

    `deny` always takes precedence over `allow`. Empty or non-string tool names
    fail closed whenever allow or deny rules are active.
    """
    eff_policy = coerce_tool_policy_options(policy)
    if eff_policy is None:
        return ToolPolicyCheckResult(allowed=True)

    has_deny = bool(eff_policy.deny and len(eff_policy.deny) > 0)
    has_allow = bool(eff_policy.allow and len(eff_policy.allow) > 0)

    if not isinstance(tool_name, str):
        if has_allow:
            return ToolPolicyCheckResult(allowed=False, rule_id="tool_not_in_allowlist")
        if has_deny:
            return ToolPolicyCheckResult(allowed=False, rule_id="tool_invalid_name")
        return ToolPolicyCheckResult(allowed=True)

    if has_deny and eff_policy.deny is not None:
        for pattern in eff_policy.deny:
            if tool_glob_to_regex(pattern).search(tool_name) is not None:
                return ToolPolicyCheckResult(
                    allowed=False,
                    rule_id=f"tool_denied:{pattern}",
                )

    if tool_name == "":
        if has_allow:
            return ToolPolicyCheckResult(allowed=False, rule_id="tool_not_in_allowlist")
        if has_deny:
            return ToolPolicyCheckResult(allowed=False, rule_id="tool_invalid_name")
        return ToolPolicyCheckResult(allowed=True)

    if has_allow and eff_policy.allow is not None:
        allowed = any(
            tool_glob_to_regex(pattern).search(tool_name) is not None
            for pattern in eff_policy.allow
        )
        if not allowed:
            return ToolPolicyCheckResult(allowed=False, rule_id="tool_not_in_allowlist")

    return ToolPolicyCheckResult(allowed=True)


def create_violation_event(
    *,
    rule_id: str,
    category: ViolationCategory,
    direction: ViolationDirection,
    action: ViolationAction,
    match_count: int,
    method: str | None = None,
    tool_name: str | None = None,
    field_path: str | None = None,
) -> ViolationEvent:
    timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return ViolationEvent(
        rule_id=rule_id,
        category=category,
        direction=direction,
        action=action,
        match_count=match_count,
        timestamp=timestamp,
        method=method,
        tool_name=tool_name,
        field_path=field_path,
    )


def emit_violation(
    options: GuardOptions | None,
    *,
    rule_id: str,
    category: ViolationCategory,
    direction: ViolationDirection,
    action: ViolationAction,
    match_count: int,
    method: str | None = None,
    tool_name: str | None = None,
    field_path: str | None = None,
) -> ViolationEvent:
    safe_field_path: str | None = field_path
    if safe_field_path is not None:
        secret_opts = (
            resolve_effective_secret_options(options) if options is not None else None
        )
        safe_field_path = redact_text(safe_field_path, secret_opts).text

    event = create_violation_event(
        rule_id=rule_id,
        category=category,
        direction=direction,
        action=action,
        match_count=match_count,
        method=method,
        tool_name=tool_name,
        field_path=safe_field_path,
    )
    if options is not None and options.on_violation is not None:
        try:
            options.on_violation(event)
        except Exception:
            # Never let a user telemetry callback crash or bypass enforcement.
            pass
    return event


def create_blocked_jsonrpc_error(rule_id: str) -> dict[str, Any]:
    return {
        "code": MCP_CORDON_BLOCKED_CODE,
        "message": f"Blocked by mcp-cordon policy (rule: {rule_id})",
    }


def resolve_effective_path_options(
    options: GuardOptions | Mapping[str, Any] | None = None,
) -> PathPolicyOptions | None:
    opts = coerce_guard_options(options)
    if opts.paths is False:
        if opts.exclude_projects:
            return PathPolicyOptions(
                use_default_deny_globs=False,
                exclude_projects=tuple(opts.exclude_projects),
            )
        return None

    base = (
        coerce_path_policy_options(opts.paths)
        if opts.paths is not None
        else PathPolicyOptions(use_default_deny_globs=True)
    )

    if opts.exclude_projects:
        combined = tuple(base.exclude_projects or ()) + tuple(opts.exclude_projects)
        return PathPolicyOptions(
            allow_roots=base.allow_roots,
            deny_globs=base.deny_globs,
            use_default_deny_globs=base.use_default_deny_globs,
            case_sensitive_globs=base.case_sensitive_globs,
            exclude_projects=combined,
            base_dir=base.base_dir,
            max_depth=base.max_depth,
        )

    return base


def resolve_effective_secret_options(
    options: GuardOptions | Mapping[str, Any] | None = None,
) -> SecretScanOptions | None:
    opts = coerce_guard_options(options)
    if opts.secrets is False:
        return None
    if opts.secrets is None:
        return SecretScanOptions(mode="redact")
    return coerce_secret_scan_options(opts.secrets)


def _utf8_byte_len(text: str) -> int:
    return len(text.encode("utf-8", errors="replace"))


def _to_jsonable(
    value: Any,
    _seen: set[int] | None = None,
    _depth: int = 0,
) -> Any:
    if _depth > _MAX_JSONABLE_DEPTH:
        raise ValueError("Max normalization depth exceeded")

    if value is None or isinstance(value, (bool, int, float, str)):
        return value

    if isinstance(value, (datetime, date, time)):
        return value.isoformat()

    if isinstance(value, timedelta):
        return value.total_seconds()

    if isinstance(value, (decimal.Decimal, uuid.UUID)):
        return str(value)

    if isinstance(value, os.PathLike):
        fs_path = os.fspath(value)
        if isinstance(fs_path, bytes):
            return fs_path.decode("utf-8", errors="replace")
        return fs_path

    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")

    if isinstance(value, memoryview):
        return value.tobytes().decode("utf-8", errors="replace")

    if isinstance(
        value,
        (
            type,
            types.ModuleType,
            types.FunctionType,
            types.MethodType,
            types.BuiltinFunctionType,
            types.BuiltinMethodType,
        ),
    ):
        raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")

    seen = _seen if _seen is not None else set()
    obj_id = id(value)
    if obj_id in seen:
        raise ValueError("Circular reference detected")
    seen.add(obj_id)
    try:
        if isinstance(value, enum.Enum):
            return _to_jsonable(value.value, seen, _depth + 1)

        if isinstance(value, Mapping):
            return {
                str(k): _to_jsonable(v, seen, _depth + 1) for k, v in value.items()
            }

        if isinstance(value, (list, tuple, set, frozenset, collections.abc.Sequence)):
            return [_to_jsonable(item, seen, _depth + 1) for item in value]

        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            return {
                f.name: _to_jsonable(getattr(value, f.name), seen, _depth + 1)
                for f in dataclasses.fields(value)
            }

        try:
            raw_dict = object.__getattribute__(value, "__dict__")
        except Exception:
            raw_dict = None

        model_dump: Any = None
        if callable(getattr(type(value), "model_dump", None)):
            try:
                model_dump = getattr(value, "model_dump")
            except Exception:
                model_dump = None
        elif isinstance(raw_dict, dict):
            fn = raw_dict.get("model_dump")
            if callable(fn):
                model_dump = fn
        if callable(model_dump):
            try:
                dumped = model_dump(mode="json")
            except TypeError:
                dumped = model_dump()
            return _to_jsonable(dumped, seen, _depth + 1)

        out: dict[str, Any] = {}
        if isinstance(raw_dict, dict):
            for k, v in raw_dict.items():
                if isinstance(k, str) and not (k.startswith("__") and k.endswith("__")):
                    out[k] = _to_jsonable(v, seen, _depth + 1)

        for cls in type(value).__mro__:
            raw_slots = cls.__dict__.get("__slots__", ())
            slot_iter: Sequence[str] = (
                (raw_slots,) if isinstance(raw_slots, str) else raw_slots
            )
            for slot in slot_iter:
                if not isinstance(slot, str) or slot in ("__dict__", "__weakref__"):
                    continue
                if slot.startswith("__") and not slot.endswith("__"):
                    cls_name = cls.__name__.lstrip("_")
                    slot = f"_{cls_name}{slot}" if cls_name else slot
                if slot not in out:
                    try:
                        out[slot] = _to_jsonable(getattr(value, slot), seen, _depth + 1)
                    except Exception:
                        continue
            for name, desc in cls.__dict__.items():
                if not name.startswith("_") and name not in out and isinstance(desc, property):
                    try:
                        out[name] = _to_jsonable(getattr(value, name), seen, _depth + 1)
                    except Exception:
                        continue

        if out or isinstance(raw_dict, dict):
            return out

        raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")
    finally:
        seen.discard(obj_id)


def _safe_json_byte_length(value: Any) -> int:
    try:
        try:
            serialized = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
        except TypeError:
            normalized = _to_jsonable(value)
            serialized = json.dumps(
                normalized, separators=(",", ":"), ensure_ascii=False
            )
        try:
            return len(serialized.encode("utf-8"))
        except UnicodeEncodeError:
            try:
                ascii_ser = json.dumps(value, separators=(",", ":"), ensure_ascii=True)
            except TypeError:
                ascii_ser = json.dumps(
                    _to_jsonable(value), separators=(",", ":"), ensure_ascii=True
                )
            return len(ascii_ser.encode("ascii"))
    except Exception:
        return sys.maxsize


def _fit_prefix_to_json_bytes(
    source_text: str,
    max_bytes: int,
    build_payload: Callable[[str], Any],
) -> str | None:
    if _safe_json_byte_length(build_payload("")) > max_bytes:
        return None
    if _safe_json_byte_length(build_payload(source_text)) <= max_bytes:
        return source_text

    low = 0
    high = len(source_text)
    while low < high:
        mid = (low + high + 1) // 2
        candidate = source_text[:mid]
        if _safe_json_byte_length(build_payload(candidate)) <= max_bytes:
            low = mid
        else:
            high = mid - 1
    return source_text[:low]


def enforce_response_size(
    payload: T,
    max_response_bytes: int | None,
    on_oversize: OversizeAction = "truncate",
) -> OversizeCheckResult[T]:
    """Check outbound response size against `max_response_bytes` (UTF-8 JSON bytes)
    and either block or truncate cleanly without splitting multi-byte UTF-8 sequences.
    Fails over to `action='blocked'` when the payload shape cannot fit under the cap.
    """
    if max_response_bytes is None or max_response_bytes <= 0:
        return OversizeCheckResult(exceeded=False, byte_length=0, payload=payload)

    byte_length = _safe_json_byte_length(payload)
    if byte_length <= max_response_bytes:
        return OversizeCheckResult(
            exceeded=False, byte_length=byte_length, payload=payload
        )

    if on_oversize == "block":
        return OversizeCheckResult(
            exceeded=True,
            action="blocked",
            byte_length=byte_length,
            payload=payload,
        )

    notice = f"\n[TRUNCATED by mcp-cordon: response exceeded {max_response_bytes} bytes]"
    short_notice = "[TRUNCATED by mcp-cordon]"

    work_payload: Any = payload
    if not isinstance(payload, (dict, str)):
        try:
            work_payload = _to_jsonable(payload)
        except Exception:
            work_payload = payload

    # Case 1: MCP CallToolResult-shaped dict/object with `content: [...]`
    if isinstance(work_payload, dict) and isinstance(work_payload.get("content"), list):
        items: list[Any] = work_payload["content"]
        is_err_val = work_payload.get("isError", work_payload.get("is_error"))
        minimal_base: dict[str, Any] = (
            {"isError": is_err_val, "content": []}
            if isinstance(is_err_val, bool)
            else {"content": []}
        )
        base: dict[str, Any] = {
            k: v
            for k, v in work_payload.items()
            if k not in ("content", "structuredContent", "structured_content")
        }
        base["content"] = []

        marker = notice
        if (
            _safe_json_byte_length(
                {**base, "content": [{"type": "text", "text": notice.lstrip()}]}
            )
            > max_response_bytes
        ):
            if (
                _safe_json_byte_length(
                    {
                        **minimal_base,
                        "content": [{"type": "text", "text": notice.lstrip()}],
                    }
                )
                <= max_response_bytes
            ):
                base = minimal_base
            elif (
                _safe_json_byte_length(
                    {**base, "content": [{"type": "text", "text": short_notice}]}
                )
                <= max_response_bytes
            ):
                marker = short_notice
            elif (
                _safe_json_byte_length(
                    {
                        **minimal_base,
                        "content": [{"type": "text", "text": short_notice}],
                    }
                )
                <= max_response_bytes
            ):
                base = minimal_base
                marker = short_notice
            else:
                return OversizeCheckResult(
                    exceeded=True,
                    action="blocked",
                    byte_length=byte_length,
                    payload=payload,
                )

        notice_item: dict[str, Any] = {"type": "text", "text": marker.lstrip()}
        truncated_content: list[Any] = []
        appended_notice = False

        for idx, item in enumerate(items):
            has_more = idx < len(items) - 1

            if (
                isinstance(item, dict)
                and item.get("type") == "text"
                and isinstance(item.get("text"), str)
            ):
                with_full = (
                    {**base, "content": [*truncated_content, item, notice_item]}
                    if has_more
                    else {**base, "content": [*truncated_content, item]}
                )
                if _safe_json_byte_length(with_full) <= max_response_bytes:
                    truncated_content.append(dict(item))
                    continue

                candidate_bases: list[dict[str, Any]] = [
                    dict(item),
                    {"type": "text", "text": ""},
                ]
                fitted_item: dict[str, Any] | None = None
                for item_base in candidate_bases:
                    prefix = _fit_prefix_to_json_bytes(
                        item["text"],
                        max_response_bytes,
                        lambda p, ib=item_base: {
                            **base,
                            "content": [
                                *truncated_content,
                                {**ib, "text": f"{p}{marker}"},
                            ],
                        },
                    )
                    if prefix is not None:
                        fitted_item = {**item_base, "text": f"{prefix}{marker}"}
                        break

                if fitted_item is not None:
                    truncated_content.append(fitted_item)
                    appended_notice = True
                elif (
                    _safe_json_byte_length(
                        {**base, "content": [*truncated_content, notice_item]}
                    )
                    <= max_response_bytes
                ):
                    truncated_content.append(notice_item)
                    appended_notice = True
                break
            else:
                with_item_and_notice = {
                    **base,
                    "content": [*truncated_content, item, notice_item],
                }
                if _safe_json_byte_length(with_item_and_notice) <= max_response_bytes:
                    truncated_content.append(item)
                else:
                    if (
                        _safe_json_byte_length(
                            {**base, "content": [*truncated_content, notice_item]}
                        )
                        <= max_response_bytes
                    ):
                        truncated_content.append(notice_item)
                        appended_notice = True
                    break

        if not appended_notice:
            while (
                truncated_content
                and _safe_json_byte_length(
                    {**base, "content": [*truncated_content, notice_item]}
                )
                > max_response_bytes
            ):
                truncated_content.pop()
            truncated_content.append(notice_item)

        result_obj: dict[str, Any] = {**base, "content": truncated_content}
        if _safe_json_byte_length(result_obj) > max_response_bytes:
            return OversizeCheckResult(
                exceeded=True,
                action="blocked",
                byte_length=byte_length,
                payload=payload,
            )

        return OversizeCheckResult(
            exceeded=True,
            action="truncated",
            byte_length=byte_length,
            payload=result_obj,  # type: ignore[arg-type]
        )

    # Case 2: MCP ReadResourceResult-shaped dict/object with `contents: [...]`
    if isinstance(work_payload, dict) and isinstance(work_payload.get("contents"), list):
        items = work_payload["contents"]
        minimal_base = {"contents": []}
        base = {k: v for k, v in work_payload.items() if k != "contents"}
        base["contents"] = []
        if (
            _safe_json_byte_length(base) + _utf8_byte_len(short_notice) + 32
            > max_response_bytes
        ):
            base = minimal_base

        def choose_marker(build_fn: Callable[[str], Any]) -> str | None:
            if _safe_json_byte_length(build_fn(notice)) <= max_response_bytes:
                return notice
            if _safe_json_byte_length(build_fn(short_notice)) <= max_response_bytes:
                return short_notice
            return None

        truncated_contents: list[Any] = []

        for idx, item in enumerate(items):
            has_more = idx < len(items) - 1

            if isinstance(item, dict) and isinstance(item.get("text"), str):
                probe_size = _safe_json_byte_length(
                    {**base, "contents": [*truncated_contents, item]}
                )
                if not has_more and probe_size <= max_response_bytes:
                    truncated_contents.append(dict(item))
                    continue
                if (
                    has_more
                    and probe_size + _utf8_byte_len(short_notice) + 64
                    <= max_response_bytes
                ):
                    truncated_contents.append(dict(item))
                    continue

                clean_minimal: dict[str, Any] = {}
                if isinstance(item.get("uri"), str):
                    clean_minimal["uri"] = item["uri"]
                if isinstance(item.get("mimeType"), str):
                    clean_minimal["mimeType"] = item["mimeType"]
                clean_minimal["text"] = ""

                fitted: dict[str, Any] | None = None
                for item_base in (dict(item), clean_minimal):
                    chosen_marker = choose_marker(
                        lambda m, ib=item_base: {
                            **base,
                            "contents": [*truncated_contents, {**ib, "text": m}],
                        }
                    )
                    if chosen_marker is None:
                        continue
                    prefix = _fit_prefix_to_json_bytes(
                        item["text"],
                        max_response_bytes,
                        lambda p, ib=item_base, cm=chosen_marker: {
                            **base,
                            "contents": [
                                *truncated_contents,
                                {**ib, "text": f"{p}{cm}"},
                            ],
                        },
                    )
                    if prefix is not None:
                        fitted = {**item_base, "text": f"{prefix}{chosen_marker}"}
                        break
                if fitted is not None:
                    truncated_contents.append(fitted)
                break

            elif isinstance(item, dict) and isinstance(item.get("blob"), str):
                def make_text_replacement(
                    m: str, src_item: dict[str, Any] = item
                ) -> dict[str, Any]:
                    out: dict[str, Any] = {}
                    if isinstance(src_item.get("uri"), str):
                        out["uri"] = src_item["uri"]
                    if isinstance(src_item.get("mimeType"), str):
                        out["mimeType"] = "text/plain"
                    out["text"] = m.lstrip()
                    return out

                chosen_marker = choose_marker(
                    lambda m: {
                        **base,
                        "contents": [*truncated_contents, make_text_replacement(m)],
                    }
                )
                if chosen_marker is not None:
                    truncated_contents.append(make_text_replacement(chosen_marker))
                break

            else:
                if (
                    _safe_json_byte_length(
                        {**base, "contents": [*truncated_contents, item]}
                    )
                    <= max_response_bytes
                ):
                    truncated_contents.append(item)
                else:
                    break

        result_obj = {**base, "contents": truncated_contents}
        if (items and not truncated_contents) or (
            _safe_json_byte_length(result_obj) > max_response_bytes
        ):
            return OversizeCheckResult(
                exceeded=True,
                action="blocked",
                byte_length=byte_length,
                payload=payload,
            )

        return OversizeCheckResult(
            exceeded=True,
            action="truncated",
            byte_length=byte_length,
            payload=result_obj,  # type: ignore[arg-type]
        )

    # Case 3: MCP GetPromptResult-shaped dict/object with `messages: [...]`
    if isinstance(work_payload, dict) and isinstance(work_payload.get("messages"), list):
        items = work_payload["messages"]
        minimal_base = {"messages": []}
        base = {"messages": []}
        if isinstance(work_payload.get("description"), str):
            base["description"] = work_payload["description"]
        if (
            _safe_json_byte_length(
                {
                    **base,
                    "messages": [
                        {
                            "role": "assistant",
                            "content": {"type": "text", "text": short_notice},
                        }
                    ],
                }
            )
            > max_response_bytes
        ):
            base = minimal_base

        truncated_messages: list[Any] = []
        for idx, msg in enumerate(items):
            has_more = idx < len(items) - 1
            probe_size = _safe_json_byte_length(
                {**base, "messages": [*truncated_messages, msg]}
            )
            if (
                has_more
                and probe_size + _utf8_byte_len(short_notice) + 64 <= max_response_bytes
            ):
                truncated_messages.append(msg)
                continue

            role = (
                msg["role"]
                if isinstance(msg, dict) and isinstance(msg.get("role"), str)
                else "assistant"
            )
            content = msg.get("content") if isinstance(msg, dict) else None
            if (
                isinstance(content, dict)
                and content.get("type") == "text"
                and isinstance(content.get("text"), str)
            ):
                chosen_marker: str | None = None
                for cand in (notice, short_notice):
                    if (
                        _safe_json_byte_length(
                            {
                                **base,
                                "messages": [
                                    *truncated_messages,
                                    {
                                        "role": role,
                                        "content": {"type": "text", "text": cand},
                                    },
                                ],
                            }
                        )
                        <= max_response_bytes
                    ):
                        chosen_marker = cand
                        break

                if chosen_marker is not None:
                    prefix = _fit_prefix_to_json_bytes(
                        content["text"],
                        max_response_bytes,
                        lambda p, r=role, cm=chosen_marker: {
                            **base,
                            "messages": [
                                *truncated_messages,
                                {
                                    "role": r,
                                    "content": {"type": "text", "text": f"{p}{cm}"},
                                },
                            ],
                        },
                    )
                    if prefix is not None:
                        truncated_messages.append(
                            {
                                "role": role,
                                "content": {
                                    "type": "text",
                                    "text": f"{prefix}{chosen_marker}",
                                },
                            }
                        )
                break
            else:
                fallback_msg = {
                    "role": role,
                    "content": {"type": "text", "text": short_notice},
                }
                if (
                    _safe_json_byte_length(
                        {**base, "messages": [*truncated_messages, fallback_msg]}
                    )
                    <= max_response_bytes
                ):
                    truncated_messages.append(fallback_msg)
                break

        result_obj = {**base, "messages": truncated_messages}
        if (items and not truncated_messages) or (
            _safe_json_byte_length(result_obj) > max_response_bytes
        ):
            return OversizeCheckResult(
                exceeded=True,
                action="blocked",
                byte_length=byte_length,
                payload=payload,
            )

        return OversizeCheckResult(
            exceeded=True,
            action="truncated",
            byte_length=byte_length,
            payload=result_obj,  # type: ignore[arg-type]
        )

    # Case 4: Plain string
    if isinstance(payload, str):
        for marker in (notice, short_notice):
            prefix = _fit_prefix_to_json_bytes(
                payload,
                max_response_bytes,
                lambda p, m=marker: f"{p}{m}",
            )
            if prefix is not None:
                return OversizeCheckResult(
                    exceeded=True,
                    action="truncated",
                    byte_length=byte_length,
                    payload=f"{prefix}{marker}",  # type: ignore[arg-type]
                )
        return OversizeCheckResult(
            exceeded=True,
            action="blocked",
            byte_length=byte_length,
            payload=payload,
        )

    # Case 5: Unknown / non-truncatable payload shape -> fail over to block
    return OversizeCheckResult(
        exceeded=True,
        action="blocked",
        byte_length=byte_length,
        payload=payload,
    )
