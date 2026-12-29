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
from typing import TYPE_CHECKING, Any, Callable, Generic, Literal, Mapping, Sequence, TypeVar

if TYPE_CHECKING:
    from .lanes import LaneIsolationPolicyOptions

from .egress import OutboundUrlPolicy, coerce_outbound_url_policy
from .paths import PathPolicyOptions, coerce_path_policy_options
from .recovery import resolve_recovery_hint, sanitize_public_rule_id
from .secrets import (
    SecretScanOptions,
    coerce_secret_scan_options,
    redact_text,
    scan_text,
)
from .untrusted import (
    UNTRUSTED_ENVELOPE_HEADER,
    InjectionRiskLevel,
    PromptInjectionMatch,
    PromptInjectionScanOptions,
    UntrustedSourceKind,
    extract_wrapped_untrusted_body,
    has_invisible_characters,
    scan_prompt_injection,
    wrap_untrusted_content,
)

MCP_CORDON_BLOCKED_CODE = -32001

ViolationCategory = Literal[
    "secret",
    "path",
    "project",
    "tool",
    "size",
    "egress",
    "download",
    "injection",
    "lane",
]
ViolationDirection = Literal["inbound", "outbound", "error"]
ViolationAction = Literal["blocked", "redacted", "truncated", "audited"]
OversizeAction = Literal["truncate", "block"]
UntrustedGuardMode = Literal["frame", "block-high", "audit"]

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
    recovery_hint: str | None = None


@dataclass(frozen=True)
class UntrustedGuardOptions:
    """Opt-in outbound untrusted content framing and prompt-injection policy.

    When passed as a typed dataclass on `ToolContract.untrusted_output`, all dataclass
    fields are treated as explicitly specified; pass a mapping/dict instead to inherit
    unspecified fields from global `GuardOptions.untrusted`.
    """

    enabled: bool = True
    source_kind: UntrustedSourceKind | None = None
    trusted_tools: Sequence[str] | None = None
    mode: UntrustedGuardMode = "frame"
    boundary_tag: str = "untrusted_data"
    strip_invisible_chars: bool = True
    redact_secrets: bool = False
    injection_options: PromptInjectionScanOptions | Mapping[str, Any] | None = None


@dataclass(frozen=True)
class ToolContract:
    """Per-tool capability contract declared under `tools.contracts[pattern]`.

    Precedence rules:
    1. `tools.deny` > `tools.allow` > `tools.contracts` (allow/deny always runs first).
    2. Within `tools.contracts`, exact tool-name matches take precedence over glob patterns.
       Among matching globs, higher specificity wins: more literal (non-wildcard) characters,
       then fewer wildcards, then longer pattern length, then lexicographically earlier pattern.
       Matched contracts merge from least-specific to most-specific, and explicit `False` disables a field.
    3. Contract fields override global `GuardOptions` defaults for the matched tool.
       `untrusted_output` on a contract also overrides global `untrusted.trusted_tools`.
    4. When `allowed_arg_keys` is declared (including `()`), unknown top-level argument keys or
       non-mapping argument payloads fail closed with `rule_id="unknown_arg_key"`.
    """

    allowed_arg_keys: tuple[str, ...] | None = None
    paths: PathPolicyOptions | Mapping[str, Any] | Literal[False] | None = None
    egress: OutboundUrlPolicy | Mapping[str, Any] | Literal[False] | None = None
    untrusted_output: bool | UntrustedGuardOptions | Mapping[str, Any] | None = None
    max_response_bytes: int | None = None
    on_oversize: OversizeAction | None = None


@dataclass(frozen=True)
class ToolPolicyOptions:
    allow: Sequence[str] | None = None
    deny: Sequence[str] | None = None
    max_response_bytes: int | None = None
    on_oversize: OversizeAction = "truncate"
    contracts: Mapping[str, ToolContract | Mapping[str, Any]] | None = None


@dataclass(frozen=True)
class GuardOptions:
    secrets: SecretScanOptions | Mapping[str, Any] | Literal[False] | None = None
    paths: PathPolicyOptions | Mapping[str, Any] | Literal[False] | None = None
    exclude_projects: Sequence[str] | None = None
    tools: ToolPolicyOptions | Mapping[str, Any] | None = None
    egress: OutboundUrlPolicy | Mapping[str, Any] | Literal[False] | None = None
    untrusted: UntrustedGuardOptions | Mapping[str, Any] | Literal[False] | None = None
    lanes: LaneIsolationPolicyOptions | Mapping[str, Any] | None = None
    on_violation: Callable[[ViolationEvent], Any] | None = None


@dataclass(frozen=True)
class AllowedArgKeysCheckResult:
    allowed: bool
    unknown_keys: tuple[str, ...] = ()
    invalid_shape: bool = False
    recovery_hint: str | None = None


@dataclass(frozen=True)
class UntrustedApplyResult(Generic[T]):
    blocked: bool
    payload: T
    modified: bool = False
    rule_id: str | None = None
    block_category: ViolationCategory | None = None


@dataclass(frozen=True)
class ToolPolicyCheckResult:
    allowed: bool
    rule_id: str | None = None
    recovery_hint: str | None = None


@dataclass(frozen=True)
class OversizeCheckResult(Generic[T]):
    exceeded: bool
    byte_length: int
    payload: T
    action: Literal["truncated", "blocked"] | None = None


_VALID_UNTRUSTED_BOUNDARY_TAG_RE = re.compile(r"\A[a-zA-Z][a-zA-Z0-9_-]{0,63}\Z")


def _validate_untrusted_guard_options(opts: UntrustedGuardOptions) -> UntrustedGuardOptions:
    if opts.mode not in ("frame", "block-high", "audit"):
        raise ValueError(
            f"Invalid untrusted mode {opts.mode!r}. Expected 'frame', 'block-high', or 'audit'."
        )
    if not isinstance(opts.boundary_tag, str) or _VALID_UNTRUSTED_BOUNDARY_TAG_RE.match(
        opts.boundary_tag
    ) is None:
        raise ValueError(
            f"mcp-cordon: invalid boundary_tag {opts.boundary_tag!r} (expected alphanumeric/underscore/hyphen)."
        )
    return opts


def coerce_untrusted_guard_options(
    options: UntrustedGuardOptions | Mapping[str, Any] | Literal[False] | None,
) -> UntrustedGuardOptions | None:
    if options is None or options is False:
        return None
    if isinstance(options, UntrustedGuardOptions):
        return _validate_untrusted_guard_options(options)
    if not isinstance(options, Mapping):
        raise TypeError(
            "untrusted policy must be an UntrustedGuardOptions, mapping, False, or None."
        )
    raw_enabled = options.get("enabled", True)
    raw_source = options.get("source_kind", options.get("sourceKind"))
    raw_trusted = options.get("trusted_tools", options.get("trustedTools"))
    raw_mode = options.get("mode", "frame")
    if raw_mode not in ("frame", "block-high", "audit"):
        raise ValueError(
            f"Invalid untrusted mode {raw_mode!r}. Expected 'frame', 'block-high', or 'audit'."
        )
    raw_tag = options.get("boundary_tag", options.get("boundaryTag", "untrusted_data"))
    raw_strip = options.get(
        "strip_invisible_chars", options.get("stripInvisibleChars", True)
    )
    raw_redact = options.get("redact_secrets", options.get("redactSecrets", False))
    raw_inj = options.get("injection_options", options.get("injectionOptions"))
    return _validate_untrusted_guard_options(
        UntrustedGuardOptions(
            enabled=bool(raw_enabled),
            source_kind=raw_source,
            trusted_tools=tuple(str(t) for t in raw_trusted)
            if raw_trusted is not None
            else None,
            mode=raw_mode,
            boundary_tag=str(raw_tag),
            strip_invisible_chars=bool(raw_strip),
            redact_secrets=bool(raw_redact),
            injection_options=raw_inj,
        )
    )


def coerce_tool_contract(
    contract: ToolContract | Mapping[str, Any],
) -> ToolContract:
    if isinstance(contract, ToolContract):
        return contract
    if not isinstance(contract, Mapping):
        raise TypeError("tool contract must be a ToolContract or mapping.")

    raw_keys = contract.get("allowed_arg_keys", contract.get("allowedArgKeys"))
    raw_paths = contract.get("paths", None)
    raw_egress = contract.get("egress", None)
    raw_untrusted = contract.get(
        "untrusted_output", contract.get("untrustedOutput", None)
    )
    raw_max = contract.get("max_response_bytes", contract.get("maxResponseBytes"))
    raw_oversize = contract.get("on_oversize", contract.get("onOversize"))
    if raw_oversize is not None and raw_oversize not in ("truncate", "block"):
        raise ValueError(
            f"Invalid contract on_oversize {raw_oversize!r}. Expected 'truncate' or 'block'."
        )

    return ToolContract(
        allowed_arg_keys=tuple(str(k) for k in raw_keys)
        if raw_keys is not None
        else None,
        paths=raw_paths,
        egress=raw_egress,
        untrusted_output=raw_untrusted,
        max_response_bytes=int(raw_max) if raw_max is not None else None,
        on_oversize=raw_oversize,
    )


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
    raw_contracts = policy.get("contracts")
    coerced_contracts: dict[str, ToolContract] | None = None
    if raw_contracts is not None:
        if not isinstance(raw_contracts, Mapping):
            raise TypeError("tools.contracts must be a mapping of pattern -> ToolContract.")
        coerced_contracts = {
            str(pat): coerce_tool_contract(val) for pat, val in raw_contracts.items()
        }

    return ToolPolicyOptions(
        allow=tuple(raw_allow) if raw_allow is not None else None,
        deny=tuple(raw_deny) if raw_deny is not None else None,
        max_response_bytes=int(raw_max) if raw_max is not None else None,
        on_oversize=raw_oversize,
        contracts=coerced_contracts,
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
    raw_egress = options.get("egress", None)
    raw_untrusted = options.get("untrusted", None)
    raw_lanes = options.get("lanes", None)
    raw_on_violation = options.get("on_violation", options.get("onViolation"))

    return GuardOptions(
        secrets=raw_secrets,
        paths=raw_paths,
        exclude_projects=tuple(raw_excl) if raw_excl is not None else None,
        tools=coerce_tool_policy_options(raw_tools),
        egress=raw_egress,
        untrusted=raw_untrusted,
        lanes=raw_lanes,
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
            return ToolPolicyCheckResult(
                allowed=False,
                rule_id="tool_not_in_allowlist",
                recovery_hint=resolve_recovery_hint(
                    category="tool",
                    reason="tool_not_in_allowlist",
                    rule_id="tool_not_in_allowlist",
                ),
            )
        if has_deny:
            return ToolPolicyCheckResult(
                allowed=False,
                rule_id="tool_invalid_name",
                recovery_hint=resolve_recovery_hint(
                    category="tool",
                    reason="tool_invalid_name",
                    rule_id="tool_invalid_name",
                ),
            )
        return ToolPolicyCheckResult(allowed=True)

    if has_deny and eff_policy.deny is not None:
        for pattern in eff_policy.deny:
            if tool_glob_to_regex(pattern).search(tool_name) is not None:
                rule_id = f"tool_denied:{pattern}"
                return ToolPolicyCheckResult(
                    allowed=False,
                    rule_id=rule_id,
                    recovery_hint=resolve_recovery_hint(
                        category="tool",
                        reason="tool_denied",
                        rule_id=rule_id,
                    ),
                )

    if tool_name == "":
        if has_allow:
            return ToolPolicyCheckResult(
                allowed=False,
                rule_id="tool_not_in_allowlist",
                recovery_hint=resolve_recovery_hint(
                    category="tool",
                    reason="tool_not_in_allowlist",
                    rule_id="tool_not_in_allowlist",
                ),
            )
        if has_deny:
            return ToolPolicyCheckResult(
                allowed=False,
                rule_id="tool_invalid_name",
                recovery_hint=resolve_recovery_hint(
                    category="tool",
                    reason="tool_invalid_name",
                    rule_id="tool_invalid_name",
                ),
            )
        return ToolPolicyCheckResult(allowed=True)

    if has_allow and eff_policy.allow is not None:
        allowed = any(
            tool_glob_to_regex(pattern).search(tool_name) is not None
            for pattern in eff_policy.allow
        )
        if not allowed:
            return ToolPolicyCheckResult(
                allowed=False,
                rule_id="tool_not_in_allowlist",
                recovery_hint=resolve_recovery_hint(
                    category="tool",
                    reason="tool_not_in_allowlist",
                    rule_id="tool_not_in_allowlist",
                ),
            )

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
    recovery_hint: str | None = None,
) -> ViolationEvent:
    timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    eff_hint = recovery_hint
    if eff_hint is None and action == "blocked":
        eff_hint = resolve_recovery_hint(category=category, rule_id=rule_id)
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
        recovery_hint=eff_hint,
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


_BLOCKED_DATA_OMITTED: Any = object()


def create_blocked_jsonrpc_error(
    rule_id: str,
    data: Any = _BLOCKED_DATA_OMITTED,
    *,
    category: ViolationCategory | None = None,
) -> dict[str, Any]:
    hint = resolve_recovery_hint(category=category, rule_id=rule_id)
    err: dict[str, Any] = {
        "code": MCP_CORDON_BLOCKED_CODE,
        "message": f"Blocked by mcp-cordon policy (rule: {sanitize_public_rule_id(rule_id)})",
    }
    if data is _BLOCKED_DATA_OMITTED:
        err["data"] = {"recoveryHint": hint}
    elif isinstance(data, Mapping):
        enriched = dict(data)
        existing_hint = enriched.get("recoveryHint")
        if not isinstance(existing_hint, str) or not existing_hint.strip():
            enriched["recoveryHint"] = hint
        err["data"] = enriched
    else:
        err["data"] = data
    return err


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


def resolve_effective_egress_options(
    options: GuardOptions | Mapping[str, Any] | None = None,
) -> OutboundUrlPolicy | None:
    opts = coerce_guard_options(options)
    if opts.egress is None or opts.egress is False:
        return None
    return coerce_outbound_url_policy(opts.egress)


def resolve_effective_untrusted_options(
    options: GuardOptions | Mapping[str, Any] | None = None,
) -> UntrustedGuardOptions | None:
    opts = coerce_guard_options(options)
    coerced = coerce_untrusted_guard_options(opts.untrusted)
    if coerced is None or not coerced.enabled:
        return None
    return coerced


def is_tool_trusted(
    tool_name: str | None,
    untrusted: UntrustedGuardOptions | None,
) -> bool:
    if not tool_name or untrusted is None or not untrusted.trusted_tools:
        return False
    return any(
        tool_glob_to_regex(pattern).search(tool_name) is not None
        for pattern in untrusted.trusted_tools
    )


def _dedupe_strings(*lists: Sequence[str] | None) -> tuple[str, ...]:
    out: list[str] = []
    seen: set[str] = set()
    for seq in lists:
        if not seq:
            continue
        for item in seq:
            if item not in seen:
                seen.add(item)
                out.append(item)
    return tuple(out)


def _merge_layered_path_policy(
    broader: PathPolicyOptions | Mapping[str, Any] | Literal[False] | None,
    narrower: PathPolicyOptions | Mapping[str, Any] | Literal[False],
) -> PathPolicyOptions | Mapping[str, Any] | Literal[False]:
    if broader is None or broader is False:
        return narrower
    b_opts = coerce_path_policy_options(broader)
    b_use_defaults = b_opts.use_default_deny_globs
    b_deny = tuple(b_opts.deny_globs or ())
    b_excl = tuple(b_opts.exclude_projects or ())

    if narrower is False:
        if not b_use_defaults and not b_deny and not b_excl:
            return False
        return PathPolicyOptions(
            use_default_deny_globs=b_use_defaults,
            deny_globs=b_deny or None,
            exclude_projects=b_excl or None,
        )

    n_opts = coerce_path_policy_options(narrower)
    deny_globs = _dedupe_strings(b_deny, n_opts.deny_globs)
    exclude_projects = _dedupe_strings(b_excl, n_opts.exclude_projects)
    return PathPolicyOptions(
        allow_roots=n_opts.allow_roots if n_opts.allow_roots is not None else b_opts.allow_roots,
        deny_globs=deny_globs or None,
        use_default_deny_globs=b_use_defaults or n_opts.use_default_deny_globs,
        case_sensitive_globs=n_opts.case_sensitive_globs,
        exclude_projects=exclude_projects or None,
        base_dir=n_opts.base_dir if n_opts.base_dir is not None else b_opts.base_dir,
        max_depth=n_opts.max_depth,
        max_path_length=n_opts.max_path_length,
    )


def _merge_layered_egress_policy(
    broader: OutboundUrlPolicy | Mapping[str, Any] | Literal[False] | None,
    narrower: OutboundUrlPolicy | Mapping[str, Any] | Literal[False],
) -> OutboundUrlPolicy | Mapping[str, Any] | Literal[False]:
    if narrower is False or broader is None or broader is False:
        return narrower
    b_opts = coerce_outbound_url_policy(broader)
    n_opts = coerce_outbound_url_policy(narrower)
    blocked_hosts = _dedupe_strings(b_opts.blocked_hosts, n_opts.blocked_hosts)
    blocked_cidrs = _dedupe_strings(b_opts.blocked_cidrs, n_opts.blocked_cidrs)
    allow_priv = bool(b_opts.allow_private_networks) and bool(
        n_opts.allow_private_networks
    )
    return OutboundUrlPolicy(
        allowed_domains=n_opts.allowed_domains,
        allowed_protocols=n_opts.allowed_protocols,
        allowed_ports=n_opts.allowed_ports,
        blocked_hosts=blocked_hosts,
        blocked_cidrs=blocked_cidrs,
        allow_private_networks=allow_priv,
        max_redirects=n_opts.max_redirects,
        allow_https_downgrade=n_opts.allow_https_downgrade,
        max_url_length=n_opts.max_url_length,
    )


def resolve_tool_contract(
    tool_name: str,
    policy: ToolPolicyOptions | Mapping[str, Any] | None = None,
) -> ToolContract | None:
    """Resolve the effective merged ToolContract for `tool_name` from `policy.contracts`.

    Precedence: exact tool name > more-specific glob (more literal chars > fewer wildcards >
    lexicographically earlier pattern by Unicode code point). Layered contracts merge from
    least-specific to most-specific without loosening deny lists (`deny_globs`, `exclude_projects`,
    `use_default_deny_globs`, `blocked_hosts`, `blocked_cidrs`, `allow_private_networks`).
    """
    eff_policy = coerce_tool_policy_options(policy)
    if eff_policy is None or not eff_policy.contracts or not tool_name:
        return None

    matched: list[tuple[bool, int, int, str, ToolContract]] = []
    for pattern, raw_contract in eff_policy.contracts.items():
        if raw_contract is None:
            continue
        contract = coerce_tool_contract(raw_contract)
        has_wildcard = "*" in pattern or "?" in pattern
        if not has_wildcard:
            if pattern == tool_name:
                matched.append((True, len(pattern), 0, pattern, contract))
        elif tool_glob_to_regex(pattern).search(tool_name) is not None:
            wildcards = pattern.count("*") + pattern.count("?")
            matched.append((False, len(pattern) - wildcards, wildcards, pattern, contract))

    if not matched:
        return None
    if len(matched) == 1:
        return matched[0][4]

    # Sort ascending by specificity so later entries override earlier entries;
    # lexicographically earlier (by code point) pattern wins tie-break (sorts later).
    def _sort_key(
        entry: tuple[bool, int, int, str, ToolContract],
    ) -> tuple[int, int, int, tuple[int, ...]]:
        is_exact, lit_count, wc_count, pat, _ = entry
        inv_lex = tuple(-ord(ch) for ch in pat)
        return (1 if is_exact else 0, lit_count, -wc_count, inv_lex)

    matched.sort(key=_sort_key)

    allowed_arg_keys: tuple[str, ...] | None = None
    paths_val: Any = None
    egress_val: Any = None
    untrusted_val: Any = None
    max_bytes_val: int | None = None
    on_oversize_val: OversizeAction | None = None

    for _, _, _, _, c in matched:
        if c.allowed_arg_keys is not None:
            allowed_arg_keys = c.allowed_arg_keys
        if c.paths is not None:
            paths_val = _merge_layered_path_policy(paths_val, c.paths)
        if c.egress is not None:
            egress_val = _merge_layered_egress_policy(egress_val, c.egress)
        if c.untrusted_output is not None:
            untrusted_val = c.untrusted_output
        if c.max_response_bytes is not None:
            max_bytes_val = c.max_response_bytes
        if c.on_oversize is not None:
            on_oversize_val = c.on_oversize

    return ToolContract(
        allowed_arg_keys=allowed_arg_keys,
        paths=paths_val,
        egress=egress_val,
        untrusted_output=untrusted_val,
        max_response_bytes=max_bytes_val,
        on_oversize=on_oversize_val,
    )


def resolve_effective_path_options_for_tool(
    options: GuardOptions | None,
    contract: ToolContract | None,
    global_path_options: PathPolicyOptions | None,
) -> PathPolicyOptions | None:
    if contract is None or contract.paths is None:
        return global_path_options

    global_use_defaults = (
        global_path_options.use_default_deny_globs
        if global_path_options is not None
        else False
    )
    global_deny_globs = (
        tuple(global_path_options.deny_globs or ())
        if global_path_options is not None
        else ()
    )
    global_exclude = _dedupe_strings(
        global_path_options.exclude_projects if global_path_options is not None else None,
        options.exclude_projects if options is not None else None,
    )

    # Never loosen global deny rules (deny_globs, exclude_projects, use_default_deny_globs) even on paths=False.
    if contract.paths is False:
        if not global_use_defaults and not global_deny_globs and not global_exclude:
            return None
        return PathPolicyOptions(
            use_default_deny_globs=global_use_defaults,
            deny_globs=global_deny_globs or None,
            exclude_projects=global_exclude or None,
            base_dir=global_path_options.base_dir if global_path_options is not None else None,
            max_depth=(
                global_path_options.max_depth
                if global_path_options is not None
                else 64
            ),
            max_path_length=(
                global_path_options.max_path_length
                if global_path_options is not None
                else 4096
            ),
        )

    base = coerce_path_policy_options(contract.paths)
    deny_globs = _dedupe_strings(global_deny_globs, base.deny_globs)
    exclude_projects = _dedupe_strings(global_exclude, base.exclude_projects)
    use_defaults = global_use_defaults or base.use_default_deny_globs

    return PathPolicyOptions(
        allow_roots=base.allow_roots,
        deny_globs=deny_globs or None,
        use_default_deny_globs=use_defaults,
        case_sensitive_globs=base.case_sensitive_globs,
        exclude_projects=exclude_projects or None,
        base_dir=(
            base.base_dir
            if base.base_dir is not None
            else (global_path_options.base_dir if global_path_options is not None else None)
        ),
        max_depth=base.max_depth,
        max_path_length=base.max_path_length,
    )


def resolve_effective_egress_options_for_tool(
    contract: ToolContract | None,
    global_egress_options: OutboundUrlPolicy | None,
) -> OutboundUrlPolicy | None:
    if contract is None or contract.egress is None:
        return global_egress_options
    if contract.egress is False:
        return None
    eff = coerce_outbound_url_policy(contract.egress)
    if global_egress_options is None:
        return eff

    # Never loosen global deny lists (blocked_hosts, blocked_cidrs, block_sensitive_tlds)
    # or SSRF private-network blocking.
    blocked_hosts = _dedupe_strings(
        global_egress_options.blocked_hosts, eff.blocked_hosts
    )
    blocked_cidrs = _dedupe_strings(
        global_egress_options.blocked_cidrs, eff.blocked_cidrs
    )
    allow_priv = bool(global_egress_options.allow_private_networks) and bool(
        eff.allow_private_networks
    )
    block_sensitive = bool(global_egress_options.block_sensitive_tlds) or bool(
        eff.block_sensitive_tlds
    )
    return OutboundUrlPolicy(
        allowed_domains=eff.allowed_domains,
        allowed_protocols=eff.allowed_protocols,
        allowed_ports=eff.allowed_ports,
        blocked_hosts=blocked_hosts,
        blocked_cidrs=blocked_cidrs,
        allow_private_networks=allow_priv,
        block_sensitive_tlds=block_sensitive,
        max_redirects=eff.max_redirects,
        allow_https_downgrade=eff.allow_https_downgrade,
        max_url_length=eff.max_url_length,
    )


def _pick_alias(mapping: Mapping[str, Any], snake: str, camel: str, default: Any) -> Any:
    if snake in mapping:
        return mapping[snake]
    if camel in mapping:
        return mapping[camel]
    return default


def resolve_effective_untrusted_options_for_tool(
    tool_name: str | None,
    options: GuardOptions | None,
    contract: ToolContract | None,
    global_untrusted_options: UntrustedGuardOptions | None,
) -> UntrustedGuardOptions | None:
    global_raw = (
        coerce_untrusted_guard_options(options.untrusted)
        if options is not None and options.untrusted not in (None, False)
        else None
    )

    if contract is not None and contract.untrusted_output is not None:
        uo = contract.untrusted_output
        if uo is False:
            return None
        if uo is True:
            if global_raw is not None:
                return _validate_untrusted_guard_options(
                    UntrustedGuardOptions(
                        enabled=True,
                        source_kind=global_raw.source_kind,
                        trusted_tools=None,
                        mode=global_raw.mode,
                        boundary_tag=global_raw.boundary_tag,
                        strip_invisible_chars=global_raw.strip_invisible_chars,
                        redact_secrets=global_raw.redact_secrets,
                        injection_options=global_raw.injection_options,
                    )
                )
            return UntrustedGuardOptions(enabled=True)

        # Mapping merges over global_raw (supporting both snake_case and camelCase overrides);
        # typed UntrustedGuardOptions dataclass is used explicitly as provided.
        if isinstance(uo, Mapping):
            merged_dict: dict[str, Any] = {
                "enabled": uo.get("enabled", True),
                "source_kind": _pick_alias(
                    uo,
                    "source_kind",
                    "sourceKind",
                    global_raw.source_kind if global_raw is not None else None,
                ),
                # Explicit per-tool contract overrides global trusted_tools unless contract specifies its own.
                "trusted_tools": _pick_alias(uo, "trusted_tools", "trustedTools", None),
                "mode": uo.get(
                    "mode", global_raw.mode if global_raw is not None else "frame"
                ),
                "boundary_tag": _pick_alias(
                    uo,
                    "boundary_tag",
                    "boundaryTag",
                    global_raw.boundary_tag
                    if global_raw is not None
                    else "untrusted_data",
                ),
                "strip_invisible_chars": _pick_alias(
                    uo,
                    "strip_invisible_chars",
                    "stripInvisibleChars",
                    global_raw.strip_invisible_chars
                    if global_raw is not None
                    else True,
                ),
                "redact_secrets": _pick_alias(
                    uo,
                    "redact_secrets",
                    "redactSecrets",
                    global_raw.redact_secrets if global_raw is not None else False,
                ),
                "injection_options": _pick_alias(
                    uo,
                    "injection_options",
                    "injectionOptions",
                    global_raw.injection_options if global_raw is not None else None,
                ),
            }
            coerced = coerce_untrusted_guard_options(merged_dict)
        else:
            coerced = coerce_untrusted_guard_options(uo)
        if coerced is None or not coerced.enabled:
            return None
        if is_tool_trusted(tool_name, coerced):
            return None
        return coerced

    if global_untrusted_options is None:
        return None
    if is_tool_trusted(tool_name, global_untrusted_options):
        return None
    return global_untrusted_options


def check_allowed_arg_keys(
    args: Any,
    allowed_arg_keys: Sequence[str],
) -> AllowedArgKeysCheckResult:
    """Validate top-level argument keys against a tool contract's `allowed_arg_keys`.

    Fails closed on unknown keys or non-mapping argument payloads (including explicit `None`).
    """
    if not isinstance(args, Mapping):
        return AllowedArgKeysCheckResult(
            allowed=False,
            invalid_shape=True,
            recovery_hint=resolve_recovery_hint(
                category="tool",
                reason="unknown_arg_key",
                rule_id="unknown_arg_key",
            ),
        )
    allowed_set = set(allowed_arg_keys)
    unknown = tuple(str(k) for k in args.keys() if str(k) not in allowed_set)
    if unknown:
        return AllowedArgKeysCheckResult(
            allowed=False,
            unknown_keys=unknown,
            recovery_hint=resolve_recovery_hint(
                category="tool",
                reason="unknown_arg_key",
                rule_id="unknown_arg_key",
            ),
        )
    return AllowedArgKeysCheckResult(allowed=True)


def _risk_level_rank(level: InjectionRiskLevel | None) -> int:
    if level == "high":
        return 3
    if level == "medium":
        return 2
    if level == "low":
        return 1
    return 0


def _default_resource_source_kind(uri: str | None) -> UntrustedSourceKind:
    if uri and re.match(r"\Ahttps?://", uri.strip(), re.IGNORECASE):
        return "web"
    return "file"


def _emit_injection_findings(
    options: GuardOptions | None,
    matches: Sequence[PromptInjectionMatch],
    action: Literal["blocked", "audited"],
    *,
    method: str | None = None,
    tool_name: str | None = None,
    field_path: str | None = None,
) -> None:
    if not matches:
        emit_violation(
            options,
            rule_id="pi_high_risk_injection",
            category="injection",
            direction="outbound",
            action=action,
            method=method,
            tool_name=tool_name,
            field_path=field_path or None,
            match_count=1,
        )
        return
    counts_by_rule: dict[str, int] = {}
    for m in matches:
        counts_by_rule[m.rule_id] = counts_by_rule.get(m.rule_id, 0) + 1
    for rule_id, match_count in counts_by_rule.items():
        emit_violation(
            options,
            rule_id=rule_id,
            category="injection",
            direction="outbound",
            action=action,
            method=method,
            tool_name=tool_name,
            field_path=field_path or None,
            match_count=match_count,
        )


def _emit_reassembled_secret_findings(
    options: GuardOptions | None,
    matches: Sequence[Any],
    action: Literal["blocked", "redacted", "audited"],
    *,
    method: str | None = None,
    tool_name: str | None = None,
    field_path: str | None = None,
) -> None:
    counts_by_rule: dict[str, int] = {}
    for m in matches:
        counts_by_rule[m.rule_id] = counts_by_rule.get(m.rule_id, 0) + 1
    for rule_id, match_count in counts_by_rule.items():
        emit_violation(
            options,
            rule_id=rule_id,
            category="secret",
            direction="outbound",
            action=action,
            method=method,
            tool_name=tool_name,
            field_path=field_path or None,
            match_count=match_count,
        )


def _first_high_injection_rule_id(matches: Sequence[PromptInjectionMatch]) -> str:
    for m in matches:
        if m.severity == "high":
            return m.rule_id
    return matches[0].rule_id if matches else "pi_high_risk_injection"


def _copy_sdk_object(obj: Any, updates: Mapping[str, Any]) -> tuple[Any, bool]:
    """Non-mutating update helper preferring Pydantic v2 `model_copy`, then `dataclasses.replace`, then `setattr`."""
    model_copy = getattr(obj, "model_copy", None)
    if callable(model_copy):
        try:
            return model_copy(update=dict(updates)), True
        except Exception:
            pass
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        try:
            return dataclasses.replace(obj, **updates), True
        except Exception:
            pass
    try:
        for k, v in updates.items():
            setattr(obj, k, v)
        return obj, True
    except Exception:
        return obj, False


def apply_untrusted_output_policy(
    payload: T,
    untrusted_opts: UntrustedGuardOptions,
    options: GuardOptions | None,
    secret_options: SecretScanOptions | None,
    *,
    method: str | None = None,
    tool_name: str | None = None,
    resource_uri: str | None = None,
    allow_plain_string: bool = False,
) -> UntrustedApplyResult[T]:
    """Apply opt-in untrusted framing, injection scanning, spoof-resistant double-wrap
    avoidance, reassembled-secret scrubbing, EmbeddedResource + structuredContent handling,
    and `block-high` enforcement to outbound `tools/call` and `resources/read` payloads.
    """
    _validate_untrusted_guard_options(untrusted_opts)
    mode = untrusted_opts.mode
    boundary_tag = untrusted_opts.boundary_tag
    explicit_source_kind = untrusted_opts.source_kind
    strip_invisible = untrusted_opts.strip_invisible_chars
    redact_secrets = untrusted_opts.redact_secrets
    injection_options = untrusted_opts.injection_options

    def _process_text(
        text: str,
        origin: str,
        field_path: str,
        item_source_kind: UntrustedSourceKind,
    ) -> tuple[bool, str | None, ViolationCategory | None, str, bool]:
        # Returns (blocked, block_rule_id, block_category, out_text, changed)
        extracted = extract_wrapped_untrusted_body(
            text, boundary_tag, injection_options
        )
        if extracted.wrapped:
            body = extracted.body or ""
            body_scan = scan_prompt_injection(body, injection_options)
            has_body_invisible = strip_invisible and has_invisible_characters(body)
            has_body_secret = (
                redact_secrets and scan_text(text, secret_options).matched
            )
            risk_downgraded = _risk_level_rank(body_scan.risk_level) > _risk_level_rank(
                extracted.declared_risk
            )

            if not has_body_invisible and not has_body_secret and not risk_downgraded:
                is_high = (
                    body_scan.risk_level == "high" or extracted.declared_risk == "high"
                )
                if mode == "block-high" and is_high:
                    high_matches = [m for m in body_scan.matches if m.severity == "high"]
                    _emit_injection_findings(
                        options,
                        high_matches or body_scan.matches,
                        "blocked",
                        method=method,
                        tool_name=tool_name,
                        field_path=field_path,
                    )
                    return (
                        True,
                        _first_high_injection_rule_id(body_scan.matches),
                        "injection",
                        text,
                        False,
                    )
                if body_scan.flagged:
                    _emit_injection_findings(
                        options,
                        body_scan.matches,
                        "audited",
                        method=method,
                        tool_name=tool_name,
                        field_path=field_path,
                    )
                return (False, None, None, text, False)
            # Forged/stale envelope -> fall through to full scanning & re-wrapping/sanitization.

        if mode == "audit":
            scan = scan_prompt_injection(text, injection_options)
            if scan.flagged:
                _emit_injection_findings(
                    options,
                    scan.matches,
                    "audited",
                    method=method,
                    tool_name=tool_name,
                    field_path=field_path,
                )
            return (False, None, None, text, False)

        env = wrap_untrusted_content(
            text,
            source_kind=item_source_kind,
            origin=origin,
            boundary_tag=boundary_tag,
            scan_injection=True,
            injection_options=injection_options,
            strip_invisible_chars=strip_invisible,
            redact_secrets=redact_secrets,
            secret_options=secret_options,
        )

        if mode == "block-high" and env.injection_scan.risk_level == "high":
            high_matches = [
                m for m in env.injection_scan.matches if m.severity == "high"
            ]
            _emit_injection_findings(
                options,
                high_matches or env.injection_scan.matches,
                "blocked",
                method=method,
                tool_name=tool_name,
                field_path=field_path,
            )
            return (
                True,
                _first_high_injection_rule_id(env.injection_scan.matches),
                "injection",
                text,
                False,
            )

        # NB4: Re-run secret scanning/redaction if strip_invisible_chars stripped chars
        # that could have split a secret (e.g. "sk-\u200bproj-...").
        if (
            env.invisible_chars_stripped
            and not redact_secrets
            and secret_options is not None
        ):
            re_scan = scan_text(env.sanitized_content, secret_options)
            if re_scan.matched:
                sec_mode = secret_options.mode
                if sec_mode == "block":
                    _emit_reassembled_secret_findings(
                        options,
                        re_scan.matches,
                        "blocked",
                        method=method,
                        tool_name=tool_name,
                        field_path=field_path,
                    )
                    return (
                        True,
                        re_scan.matches[0].rule_id if re_scan.matches else "secret_detected",
                        "secret",
                        text,
                        False,
                    )
                if sec_mode == "redact":
                    _emit_reassembled_secret_findings(
                        options,
                        re_scan.matches,
                        "redacted",
                        method=method,
                        tool_name=tool_name,
                        field_path=field_path,
                    )
                    env = wrap_untrusted_content(
                        text,
                        source_kind=item_source_kind,
                        origin=origin,
                        boundary_tag=boundary_tag,
                        scan_injection=True,
                        injection_options=injection_options,
                        strip_invisible_chars=strip_invisible,
                        redact_secrets=True,
                        secret_options=secret_options,
                    )
                else:
                    _emit_reassembled_secret_findings(
                        options,
                        re_scan.matches,
                        "audited",
                        method=method,
                        tool_name=tool_name,
                        field_path=field_path,
                    )

        if env.injection_scan.flagged:
            _emit_injection_findings(
                options,
                env.injection_scan.matches,
                "audited",
                method=method,
                tool_name=tool_name,
                field_path=field_path,
            )

        return (False, None, None, env.framed_text, True)

    def _process_structured(
        node: Any,
        origin: str,
        field_path: str,
        item_source_kind: UntrustedSourceKind,
        active: set[int],
        memo: dict[int, tuple[Any, bool]],
        keepalive: list[Any],
        depth: int,
    ) -> tuple[bool, str | None, ViolationCategory | None, Any, bool]:
        if depth > 64:
            emit_violation(
                options,
                rule_id="untrusted_max_depth_exceeded",
                category="injection",
                direction="outbound",
                action="audited" if mode == "audit" else "blocked",
                method=method,
                tool_name=tool_name,
                field_path=field_path or None,
                match_count=1,
            )
            if mode == "audit":
                return (False, None, None, node, False)
            return (True, "untrusted_max_depth_exceeded", "injection", node, False)
        if isinstance(node, str):
            return _process_text(node, origin, field_path, item_source_kind)
        if node is None or isinstance(node, (bool, int, float, bytes, bytearray)):
            return (False, None, None, node, False)
        node_id = id(node)
        if node_id in active:
            return (False, None, None, node, False)
        if node_id in memo:
            cached_val, cached_changed = memo[node_id]
            return (False, None, None, cached_val, cached_changed)

        active.add(node_id)
        keepalive.append(node)
        try:
            if isinstance(node, list):
                changed = False
                out_list = list(node)
                for idx, item in enumerate(node):
                    blocked, rule_id, bcat, val, item_changed = _process_structured(
                        item,
                        origin,
                        f"{field_path}[{idx}]",
                        item_source_kind,
                        active,
                        memo,
                        keepalive,
                        depth + 1,
                    )
                    if blocked:
                        return (True, rule_id, bcat, node, False)
                    if item_changed:
                        changed = True
                        out_list[idx] = val
                res_val = out_list if changed else node
                memo[node_id] = (res_val, changed)
                return (False, None, None, res_val, changed)

            if isinstance(node, tuple):
                changed = False
                out_items = list(node)
                for idx, item in enumerate(node):
                    blocked, rule_id, bcat, val, item_changed = _process_structured(
                        item,
                        origin,
                        f"{field_path}[{idx}]",
                        item_source_kind,
                        active,
                        memo,
                        keepalive,
                        depth + 1,
                    )
                    if blocked:
                        return (True, rule_id, bcat, node, False)
                    if item_changed:
                        changed = True
                        out_items[idx] = val
                res_val = tuple(out_items) if changed else node
                memo[node_id] = (res_val, changed)
                return (False, None, None, res_val, changed)

            if isinstance(node, dict):
                changed = False
                out_dict = dict(node)
                for k, v in node.items():
                    blocked, rule_id, bcat, val, item_changed = _process_structured(
                        v,
                        origin,
                        f"{field_path}.{k}",
                        item_source_kind,
                        active,
                        memo,
                        keepalive,
                        depth + 1,
                    )
                    if blocked:
                        return (True, rule_id, bcat, node, False)
                    if item_changed:
                        changed = True
                        out_dict[k] = val
                res_val = out_dict if changed else node
                memo[node_id] = (res_val, changed)
                return (False, None, None, res_val, changed)

            return (False, None, None, node, False)
        finally:
            active.discard(node_id)

    # Case 1: Dict CallToolResult (`content: [...]` and/or `structuredContent` / `structured_content`)
    if (
        isinstance(payload, dict)
        and (
            isinstance(payload.get("content"), list)
            or "structuredContent" in payload
            or "structured_content" in payload
        )
        and (method is None or method == "tools/call")
    ):
        origin = f"mcp_tool:{tool_name}" if tool_name else "mcp_tool"
        tool_source_kind: UntrustedSourceKind = explicit_source_kind or "mcp_tool"
        modified = False
        updated_payload: dict[str, Any] = payload

        if isinstance(payload.get("content"), list):
            items: list[Any] = payload["content"]
            content_modified = False
            new_content = list(items)
            for idx, item in enumerate(items):
                if (
                    isinstance(item, dict)
                    and item.get("type") == "text"
                    and isinstance(item.get("text"), str)
                ):
                    blocked, rule_id, bcat, out_text, changed = _process_text(
                        item["text"], origin, f"content[{idx}].text", tool_source_kind
                    )
                    if blocked:
                        return UntrustedApplyResult(
                            blocked=True,
                            payload=payload,
                            modified=False,
                            rule_id=rule_id,
                            block_category=bcat,
                        )
                    if changed:
                        content_modified = True
                        new_content[idx] = {**item, "text": out_text}
                elif (
                    isinstance(item, dict)
                    and item.get("type") == "resource"
                    and isinstance(item.get("resource"), dict)
                    and isinstance(item["resource"].get("text"), str)
                ):
                    res_dict = item["resource"]
                    raw_uri = res_dict.get("uri")
                    res_uri = raw_uri if isinstance(raw_uri, str) and raw_uri else None
                    res_origin = res_uri or origin
                    res_sk = explicit_source_kind or _default_resource_source_kind(res_uri)
                    blocked, rule_id, bcat, out_text, changed = _process_text(
                        res_dict["text"],
                        res_origin,
                        f"content[{idx}].resource.text",
                        res_sk,
                    )
                    if blocked:
                        return UntrustedApplyResult(
                            blocked=True,
                            payload=payload,
                            modified=False,
                            rule_id=rule_id,
                            block_category=bcat,
                        )
                    if changed:
                        content_modified = True
                        new_content[idx] = {
                            **item,
                            "resource": {**res_dict, "text": out_text},
                        }
            if content_modified:
                modified = True
                updated_payload = {**updated_payload, "content": new_content}

        for sc_key in ("structuredContent", "structured_content"):
            if sc_key in payload and payload[sc_key] is not None:
                blocked, rule_id, bcat, new_sc, sc_changed = _process_structured(
                    payload[sc_key], origin, sc_key, tool_source_kind, set(), {}, [], 1
                )
                if blocked:
                    return UntrustedApplyResult(
                        blocked=True,
                        payload=payload,
                        modified=False,
                        rule_id=rule_id,
                        block_category=bcat,
                    )
                if sc_changed:
                    modified = True
                    updated_payload = {**updated_payload, sc_key: new_sc}

        return UntrustedApplyResult(
            blocked=False,
            payload=updated_payload if modified else payload,  # type: ignore[arg-type]
            modified=modified,
        )

    # Case 2: Dict ReadResourceResult (`contents: [...]`)
    if (
        isinstance(payload, dict)
        and isinstance(payload.get("contents"), list)
        and (method is None or method == "resources/read")
    ):
        items = payload["contents"]
        modified = False
        new_contents = list(items)
        for idx, item in enumerate(items):
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                raw_uri = item.get("uri")
                res_uri = (
                    raw_uri
                    if isinstance(raw_uri, str) and raw_uri
                    else resource_uri
                )
                origin = res_uri or "mcp_resource"
                res_sk = explicit_source_kind or _default_resource_source_kind(res_uri)
                blocked, rule_id, bcat, out_text, changed = _process_text(
                    item["text"], origin, f"contents[{idx}].text", res_sk
                )
                if blocked:
                    return UntrustedApplyResult(
                        blocked=True,
                        payload=payload,
                        modified=False,
                        rule_id=rule_id,
                        block_category=bcat,
                    )
                if changed:
                    modified = True
                    new_contents[idx] = {**item, "text": out_text}
        if modified:
            return UntrustedApplyResult(
                blocked=False,
                payload={**payload, "contents": new_contents},  # type: ignore[arg-type]
                modified=True,
            )
        return UntrustedApplyResult(blocked=False, payload=payload, modified=False)

    # Case 3: Dataclass / Pydantic / SDK object with `.content` list and/or `.structuredContent`
    has_obj_content = (
        not isinstance(payload, (str, bytes, dict, list, tuple))
        and hasattr(payload, "content")
        and isinstance(getattr(payload, "content", None), list)
    )
    has_obj_sc = not isinstance(payload, (str, bytes, dict, list, tuple)) and (
        getattr(payload, "structuredContent", None) is not None
        or getattr(payload, "structured_content", None) is not None
    )
    if (has_obj_content or has_obj_sc) and (method is None or method == "tools/call"):
        origin = f"mcp_tool:{tool_name}" if tool_name else "mcp_tool"
        tool_source_kind = explicit_source_kind or "mcp_tool"
        updates: dict[str, Any] = {}

        if has_obj_content:
            items = list(getattr(payload, "content"))
            content_modified = False
            new_content = list(items)
            for idx, item in enumerate(items):
                if (
                    isinstance(item, dict)
                    and item.get("type") == "text"
                    and isinstance(item.get("text"), str)
                ):
                    blocked, rule_id, bcat, out_text, changed = _process_text(
                        item["text"], origin, f"content[{idx}].text", tool_source_kind
                    )
                    if blocked:
                        return UntrustedApplyResult(
                            blocked=True,
                            payload=payload,
                            modified=False,
                            rule_id=rule_id,
                            block_category=bcat,
                        )
                    if changed:
                        content_modified = True
                        new_content[idx] = {**item, "text": out_text}
                elif (
                    isinstance(item, dict)
                    and item.get("type") == "resource"
                    and isinstance(item.get("resource"), dict)
                    and isinstance(item["resource"].get("text"), str)
                ):
                    res_dict = item["resource"]
                    raw_uri = res_dict.get("uri")
                    res_uri = raw_uri if isinstance(raw_uri, str) and raw_uri else None
                    res_sk = explicit_source_kind or _default_resource_source_kind(res_uri)
                    blocked, rule_id, bcat, out_text, changed = _process_text(
                        res_dict["text"],
                        res_uri or origin,
                        f"content[{idx}].resource.text",
                        res_sk,
                    )
                    if blocked:
                        return UntrustedApplyResult(
                            blocked=True,
                            payload=payload,
                            modified=False,
                            rule_id=rule_id,
                            block_category=bcat,
                        )
                    if changed:
                        content_modified = True
                        new_content[idx] = {
                            **item,
                            "resource": {**res_dict, "text": out_text},
                        }
                elif (
                    getattr(item, "type", None) == "text"
                    and isinstance(getattr(item, "text", None), str)
                ):
                    blocked, rule_id, bcat, out_text, changed = _process_text(
                        getattr(item, "text"),
                        origin,
                        f"content[{idx}].text",
                        tool_source_kind,
                    )
                    if blocked:
                        return UntrustedApplyResult(
                            blocked=True,
                            payload=payload,
                            modified=False,
                            rule_id=rule_id,
                            block_category=bcat,
                        )
                    if changed:
                        content_modified = True
                        updated_item, ok = _copy_sdk_object(item, {"text": out_text})
                        new_content[idx] = (
                            updated_item if ok else {"type": "text", "text": out_text}
                        )
                elif getattr(item, "type", None) == "resource":
                    res_obj = getattr(item, "resource", None)
                    if res_obj is not None and isinstance(
                        getattr(res_obj, "text", None), str
                    ):
                        raw_uri = getattr(res_obj, "uri", None)
                        res_uri = (
                            raw_uri if isinstance(raw_uri, str) and raw_uri else None
                        )
                        res_sk = explicit_source_kind or _default_resource_source_kind(
                            res_uri
                        )
                        blocked, rule_id, bcat, out_text, changed = _process_text(
                            getattr(res_obj, "text"),
                            res_uri or origin,
                            f"content[{idx}].resource.text",
                            res_sk,
                        )
                        if blocked:
                            return UntrustedApplyResult(
                                blocked=True,
                                payload=payload,
                                modified=False,
                                rule_id=rule_id,
                                block_category=bcat,
                            )
                        if changed:
                            content_modified = True
                            updated_res, ok_res = _copy_sdk_object(
                                res_obj, {"text": out_text}
                            )
                            if ok_res:
                                updated_item, ok_item = _copy_sdk_object(
                                    item, {"resource": updated_res}
                                )
                                new_content[idx] = (
                                    updated_item
                                    if ok_item
                                    else {"type": "resource", "resource": updated_res}
                                )
                            else:
                                new_content[idx] = {
                                    "type": "resource",
                                    "resource": {"uri": res_uri or "", "text": out_text},
                                }
            if content_modified:
                updates["content"] = new_content

        for sc_attr in ("structuredContent", "structured_content"):
            sc_val = getattr(payload, sc_attr, None)
            if sc_val is not None:
                blocked, rule_id, bcat, new_sc, sc_changed = _process_structured(
                    sc_val, origin, sc_attr, tool_source_kind, set(), {}, [], 1
                )
                if blocked:
                    return UntrustedApplyResult(
                        blocked=True,
                        payload=payload,
                        modified=False,
                        rule_id=rule_id,
                        block_category=bcat,
                    )
                if sc_changed:
                    updates[sc_attr] = new_sc

        if updates:
            updated_obj, ok = _copy_sdk_object(payload, updates)
            if ok:
                return UntrustedApplyResult(
                    blocked=False, payload=updated_obj, modified=True
                )
            fallback: dict[str, Any] = dict(updates)
            is_err = getattr(payload, "isError", getattr(payload, "is_error", None))
            if isinstance(is_err, bool):
                fallback["isError"] = is_err
            return UntrustedApplyResult(
                blocked=False,
                payload=fallback,  # type: ignore[arg-type]
                modified=True,
            )
        return UntrustedApplyResult(blocked=False, payload=payload, modified=False)

    # Case 4: Plain string return value (for `guard_tool`)
    if allow_plain_string and isinstance(payload, str):
        origin = f"mcp_tool:{tool_name}" if tool_name else "mcp_tool"
        tool_source_kind = explicit_source_kind or "mcp_tool"
        blocked, rule_id, bcat, out_text, changed = _process_text(
            payload, origin, "", tool_source_kind
        )
        if blocked:
            return UntrustedApplyResult(
                blocked=True,
                payload=payload,
                modified=False,
                rule_id=rule_id,
                block_category=bcat,
            )
        return UntrustedApplyResult(
            blocked=False,
            payload=out_text,  # type: ignore[arg-type]
            modified=changed,
        )

    return UntrustedApplyResult(blocked=False, payload=payload, modified=False)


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


def _split_framed_envelope(
    text: str, boundary_tag: str | None
) -> tuple[str, str, str] | None:
    if not boundary_tag:
        return None
    # Opening tag was already scanned/constructed by apply_untrusted_output_policy; validate strict
    # canonical grammar & inner boundary delimiters without re-running injection scan on origin/tool name.
    extracted = extract_wrapped_untrusted_body(
        text, boundary_tag, skip_open_tag_injection_scan=True
    )
    if (
        not extracted.wrapped
        or extracted.open_tag_line is None
        or extracted.body is None
    ):
        return None
    return (
        f"{UNTRUSTED_ENVELOPE_HEADER}\n{extracted.open_tag_line}\n",
        extracted.body,
        f"\n</{boundary_tag}>",
    )


def enforce_response_size(
    payload: T,
    max_response_bytes: int | None,
    on_oversize: OversizeAction = "truncate",
    preserve_boundary_tag: str | None = None,
) -> OversizeCheckResult[T]:
    """Check outbound response size against `max_response_bytes` (UTF-8 JSON bytes)
    and either block or truncate cleanly without splitting multi-byte UTF-8 sequences.
    When `preserve_boundary_tag` is supplied, framed untrusted envelopes are truncated
    strictly inside their `<boundaryTag ...>...</boundaryTag>` delimiters so boundaries
    remain intact. Fails over to `action='blocked'` when the payload shape (or minimal
    closed envelope) cannot fit under the cap.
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
                framed_parts = _split_framed_envelope(
                    item["text"], preserve_boundary_tag
                )
                fitted_item: dict[str, Any] | None = None
                if framed_parts is not None:
                    open_prefix, inner_body, close_suffix = framed_parts
                    markers = (
                        (short_notice,)
                        if marker == short_notice
                        else (notice, short_notice)
                    )
                    for item_base in candidate_bases:
                        for m in markers:
                            prefix = _fit_prefix_to_json_bytes(
                                inner_body,
                                max_response_bytes,
                                lambda p, ib=item_base, mk=m: {
                                    **base,
                                    "content": [
                                        *truncated_content,
                                        {
                                            **ib,
                                            "text": f"{open_prefix}{p}{mk}{close_suffix}",
                                        },
                                    ],
                                },
                            )
                            if prefix is not None:
                                fitted_item = {
                                    **item_base,
                                    "text": f"{open_prefix}{prefix}{m}{close_suffix}",
                                }
                                break
                        if fitted_item is not None:
                            break
                    if fitted_item is not None:
                        truncated_content.append(fitted_item)
                        appended_notice = True
                    else:
                        return OversizeCheckResult(
                            exceeded=True,
                            action="blocked",
                            byte_length=byte_length,
                            payload=payload,
                        )
                    break

                if (
                    framed_parts is None
                    and preserve_boundary_tag
                    and item["text"].startswith(UNTRUSTED_ENVELOPE_HEADER)
                ):
                    return OversizeCheckResult(
                        exceeded=True,
                        action="blocked",
                        byte_length=byte_length,
                        payload=payload,
                    )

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
            elif (
                preserve_boundary_tag
                and isinstance(item, dict)
                and item.get("type") == "resource"
                and isinstance(item.get("resource"), dict)
                and isinstance(item["resource"].get("text"), str)
            ):
                with_full = (
                    {**base, "content": [*truncated_content, item, notice_item]}
                    if has_more
                    else {**base, "content": [*truncated_content, item]}
                )
                if _safe_json_byte_length(with_full) <= max_response_bytes:
                    truncated_content.append(dict(item))
                    continue
                res_dict = item["resource"]
                framed_parts = _split_framed_envelope(
                    res_dict["text"], preserve_boundary_tag
                )
                if framed_parts is not None:
                    open_prefix, inner_body, close_suffix = framed_parts
                    markers = (
                        (short_notice,)
                        if marker == short_notice
                        else (notice, short_notice)
                    )
                    fitted_res: dict[str, Any] | None = None
                    for m in markers:
                        prefix = _fit_prefix_to_json_bytes(
                            inner_body,
                            max_response_bytes,
                            lambda p, mk=m: {
                                **base,
                                "content": [
                                    *truncated_content,
                                    {
                                        **item,
                                        "resource": {
                                            **res_dict,
                                            "text": f"{open_prefix}{p}{mk}{close_suffix}",
                                        },
                                    },
                                ],
                            },
                        )
                        if prefix is not None:
                            fitted_res = {
                                **item,
                                "resource": {
                                    **res_dict,
                                    "text": f"{open_prefix}{prefix}{m}{close_suffix}",
                                },
                            }
                            break
                    if fitted_res is not None:
                        truncated_content.append(fitted_res)
                        appended_notice = True
                        break
                    return OversizeCheckResult(
                        exceeded=True,
                        action="blocked",
                        byte_length=byte_length,
                        payload=payload,
                    )
                if (
                    framed_parts is None
                    and preserve_boundary_tag
                    and res_dict["text"].startswith(UNTRUSTED_ENVELOPE_HEADER)
                ):
                    return OversizeCheckResult(
                        exceeded=True,
                        action="blocked",
                        byte_length=byte_length,
                        payload=payload,
                    )
                if (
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

                framed_parts = _split_framed_envelope(
                    item["text"], preserve_boundary_tag
                )
                fitted: dict[str, Any] | None = None
                if framed_parts is not None:
                    open_prefix, inner_body, close_suffix = framed_parts
                    for item_base in (dict(item), clean_minimal):
                        for m in (notice, short_notice):
                            prefix = _fit_prefix_to_json_bytes(
                                inner_body,
                                max_response_bytes,
                                lambda p, ib=item_base, mk=m: {
                                    **base,
                                    "contents": [
                                        *truncated_contents,
                                        {
                                            **ib,
                                            "text": f"{open_prefix}{p}{mk}{close_suffix}",
                                        },
                                    ],
                                },
                            )
                            if prefix is not None:
                                fitted = {
                                    **item_base,
                                    "text": f"{open_prefix}{prefix}{m}{close_suffix}",
                                }
                                break
                        if fitted is not None:
                            break
                    if fitted is not None:
                        truncated_contents.append(fitted)
                    else:
                        return OversizeCheckResult(
                            exceeded=True,
                            action="blocked",
                            byte_length=byte_length,
                            payload=payload,
                        )
                    break

                if (
                    framed_parts is None
                    and preserve_boundary_tag
                    and item["text"].startswith(UNTRUSTED_ENVELOPE_HEADER)
                ):
                    return OversizeCheckResult(
                        exceeded=True,
                        action="blocked",
                        byte_length=byte_length,
                        payload=payload,
                    )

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
        framed_parts = _split_framed_envelope(payload, preserve_boundary_tag)
        if framed_parts is not None:
            open_prefix, inner_body, close_suffix = framed_parts
            for marker in (notice, short_notice):
                prefix = _fit_prefix_to_json_bytes(
                    inner_body,
                    max_response_bytes,
                    lambda p, m=marker: f"{open_prefix}{p}{m}{close_suffix}",
                )
                if prefix is not None:
                    return OversizeCheckResult(
                        exceeded=True,
                        action="truncated",
                        byte_length=byte_length,
                        payload=f"{open_prefix}{prefix}{marker}{close_suffix}",  # type: ignore[arg-type]
                    )
            return OversizeCheckResult(
                exceeded=True,
                action="blocked",
                byte_length=byte_length,
                payload=payload,
            )

        if (
            framed_parts is None
            and preserve_boundary_tag
            and payload.startswith(UNTRUSTED_ENVELOPE_HEADER)
        ):
            return OversizeCheckResult(
                exceeded=True,
                action="blocked",
                byte_length=byte_length,
                payload=payload,
            )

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
