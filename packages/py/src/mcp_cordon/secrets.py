"""Secret scanning, deterministic redaction, and cycle-safe recursive value walking."""

from __future__ import annotations

import builtins
import collections.abc
import dataclasses
import datetime
import decimal
import enum
import re
import types
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Generic, Literal, Mapping, Sequence, TypeVar

from .rules import (
    CompiledAllowlistRule,
    CompiledSecretRule,
    RuleConfidence,
    SecretRuleSpec,
    compile_allowlist_rule,
    compile_secret_rule,
    load_builtin_rules_spec,
    shannon_entropy,
)

SecretActionMode = Literal["redact", "block", "audit"]

DEFAULT_MAX_SCAN_DEPTH = 64

T = TypeVar("T")


@dataclass
class SecretMatch:
    """Zero-secret match metadata. Never stores raw credential text."""

    rule_id: str
    category: str
    start: int
    end: int
    confidence: RuleConfidence


@dataclass(frozen=True)
class ScanTextResult:
    matched: bool
    matches: list[SecretMatch]


@dataclass(frozen=True)
class RedactTextResult:
    text: str
    matched: bool
    matches: list[SecretMatch]


@dataclass(frozen=True)
class SecretScanOptions:
    mode: SecretActionMode = "redact"
    extra_rules: Sequence[SecretRuleSpec | Mapping[str, Any]] | None = None
    disable_rules: Sequence[str] | None = None
    allow_patterns: Sequence[re.Pattern[str] | str] | None = None
    max_depth: int = DEFAULT_MAX_SCAN_DEPTH


@dataclass(frozen=True)
class ValueSecretFinding:
    field_path: str
    matches: list[SecretMatch]


@dataclass(frozen=True)
class ScanValueResult(Generic[T]):
    value: T
    matched: bool
    findings: list[ValueSecretFinding]
    total_matches: int


@dataclass(frozen=True)
class _CompiledRuleSet:
    rules: tuple[CompiledSecretRule, ...]
    allowlist: tuple[CompiledAllowlistRule, ...]
    extra_allow: tuple[re.Pattern[str], ...]


_default_compiled: _CompiledRuleSet | None = None
_default_underscore_compiled: _CompiledRuleSet | None = None

_BASE_EXCEPTION_GROUP: type[BaseException] | None = getattr(
    builtins, "BaseExceptionGroup", None
)
_EXCEPTION_GROUP: type[Exception] | None = getattr(builtins, "ExceptionGroup", None)

_MISSING = object()

_EXCEPTION_KNOWN_ATTRS: tuple[str, ...] = (
    "strerror",
    "filename",
    "filename2",
    "name",
    "path",
    "text",
    "msg",
    "obj",
    "object",
    "reason",
    "value",
)

_SKIP_OBJECT_TYPES = (
    type,
    types.ModuleType,
    types.FunctionType,
    types.MethodType,
    types.BuiltinFunctionType,
    types.BuiltinMethodType,
    types.CodeType,
    types.FrameType,
    types.TracebackType,
    re.Pattern,
    datetime.datetime,
    datetime.date,
    datetime.time,
    datetime.timedelta,
    decimal.Decimal,
    uuid.UUID,
    range,
)


class _CyclePlaceholder(Exception):
    """Internal sentinel used to break cycles in immutable containers/exceptions before construction."""


def _get_instance_dict(node: Any) -> dict[str, Any] | None:
    try:
        d = object.__getattribute__(node, "__dict__")
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def _safe_get_model_dump(node: Any) -> Any:
    if callable(getattr(type(node), "model_dump", None)):
        try:
            return getattr(node, "model_dump")
        except Exception:
            return None
    d = _get_instance_dict(node)
    if d is not None:
        fn = d.get("model_dump")
        if callable(fn):
            return fn
    return None


def _collect_slot_names(obj: Any) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for cls in type(obj).__mro__:
        raw_slots = cls.__dict__.get("__slots__", ())
        if isinstance(raw_slots, str):
            slot_iter: Sequence[str] = (raw_slots,)
        else:
            slot_iter = raw_slots
        for slot in slot_iter:
            if not isinstance(slot, str):
                continue
            if slot in ("__dict__", "__weakref__"):
                continue
            if slot.startswith("__") and not slot.endswith("__"):
                cls_name = cls.__name__.lstrip("_")
                slot = f"_{cls_name}{slot}" if cls_name else slot
            if slot not in seen:
                seen.add(slot)
                names.append(slot)
    return names


def _values_equal(a: Any, b: Any) -> bool:
    if a is b:
        return True
    try:
        return bool(a == b)
    except Exception:
        return False


def _collect_placeholders(obj: Any) -> list[_CyclePlaceholder]:
    """Collect any _CyclePlaceholder instances directly or nested inside tuples."""
    if isinstance(obj, _CyclePlaceholder):
        return [obj]
    if isinstance(obj, tuple):
        found: list[_CyclePlaceholder] = []
        for item in obj:
            if isinstance(item, _CyclePlaceholder):
                found.append(item)
            elif isinstance(item, tuple):
                found.extend(_collect_placeholders(item))
        return found
    return []


def _replace_placeholder(obj: Any, ph: _CyclePlaceholder, real: Any) -> Any:
    """Replace `ph` with `real` directly or recursively inside tuples (preserving NamedTuple)."""
    if obj is ph:
        return real
    if isinstance(obj, tuple):
        changed = False
        new_items: list[Any] = []
        for item in obj:
            replaced = _replace_placeholder(item, ph, real)
            if replaced is not item:
                changed = True
            new_items.append(replaced)
        if not changed:
            return obj
        if hasattr(obj, "_fields"):
            try:
                return type(obj)(*new_items)
            except Exception:
                return tuple(new_items)
        return tuple(new_items)
    return obj


def _collect_public_properties(obj: Any) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for cls in type(obj).__mro__:
        for name, desc in cls.__dict__.items():
            if name.startswith("_") or name in seen:
                continue
            if isinstance(desc, property):
                seen.add(name)
                names.append(name)
    return names


def _collect_exception_c_attrs(exc: BaseException) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for attr in _EXCEPTION_KNOWN_ATTRS:
        if attr not in seen:
            seen.add(attr)
            names.append(attr)
    for slot in _collect_slot_names(exc):
        if slot not in seen:
            seen.add(slot)
            names.append(slot)
    return names


def coerce_secret_scan_options(
    options: SecretScanOptions | Mapping[str, Any] | None = None,
    *,
    mode: SecretActionMode | None = None,
    extra_rules: Sequence[SecretRuleSpec | Mapping[str, Any]] | None = None,
    disable_rules: Sequence[str] | None = None,
    allow_patterns: Sequence[re.Pattern[str] | str] | None = None,
    max_depth: int | None = None,
) -> SecretScanOptions:
    """Normalize SecretScanOptions from a dataclass, dict (snake/camelCase), or kwargs."""
    if isinstance(options, SecretScanOptions):
        base = options
    elif isinstance(options, Mapping):
        raw_mode = options.get("mode", "redact")
        if raw_mode not in ("redact", "block", "audit"):
            raise ValueError(
                f"Invalid secret mode {raw_mode!r}. Expected 'redact', 'block', or 'audit'."
            )
        raw_extra = options.get("extra_rules", options.get("extraRules"))
        raw_disable = options.get("disable_rules", options.get("disableRules"))
        raw_allow = options.get("allow_patterns", options.get("allowPatterns"))
        raw_depth = options.get("max_depth", options.get("maxDepth", DEFAULT_MAX_SCAN_DEPTH))
        base = SecretScanOptions(
            mode=raw_mode,
            extra_rules=tuple(raw_extra) if raw_extra is not None else None,
            disable_rules=tuple(raw_disable) if raw_disable is not None else None,
            allow_patterns=tuple(raw_allow) if raw_allow is not None else None,
            max_depth=int(raw_depth),
        )
    elif options is None:
        base = SecretScanOptions()
    else:
        raise TypeError("options must be a SecretScanOptions, mapping, or None.")

    final_mode = mode if mode is not None else base.mode
    if final_mode not in ("redact", "block", "audit"):
        raise ValueError(
            f"Invalid secret mode {final_mode!r}. Expected 'redact', 'block', or 'audit'."
        )

    return SecretScanOptions(
        mode=final_mode,
        extra_rules=extra_rules if extra_rules is not None else base.extra_rules,
        disable_rules=disable_rules if disable_rules is not None else base.disable_rules,
        allow_patterns=allow_patterns if allow_patterns is not None else base.allow_patterns,
        max_depth=max_depth if max_depth is not None else base.max_depth,
    )


def _get_default_compiled() -> _CompiledRuleSet:
    global _default_compiled
    if _default_compiled is None:
        spec = load_builtin_rules_spec()
        _default_compiled = _CompiledRuleSet(
            rules=tuple(compile_secret_rule(r) for r in spec.rules),
            allowlist=tuple(compile_allowlist_rule(a) for a in spec.allowlist),
            extra_allow=(),
        )
    return _default_compiled


def _build_ruleset(options: SecretScanOptions | None) -> _CompiledRuleSet:
    base = _get_default_compiled()
    if options is None:
        return base

    has_custom = bool(
        options.extra_rules or options.disable_rules or options.allow_patterns
    )
    if not has_custom:
        return base

    disabled = set(options.disable_rules or ())
    rules = [r for r in base.rules if r.id not in disabled]

    if options.extra_rules:
        for extra in options.extra_rules:
            compiled = compile_secret_rule(extra)
            if compiled.id not in disabled:
                rules.append(compiled)

    extra_allow: list[re.Pattern[str]] = []
    if options.allow_patterns:
        for pat in options.allow_patterns:
            if isinstance(pat, re.Pattern):
                extra_allow.append(pat)
            else:
                extra_allow.append(re.compile(str(pat)))

    return _CompiledRuleSet(
        rules=tuple(rules),
        allowlist=base.allowlist,
        extra_allow=tuple(extra_allow),
    )


def _is_allowlisted(
    candidate: str,
    rule: CompiledSecretRule,
    ruleset: _CompiledRuleSet,
) -> bool:
    for allow in ruleset.allowlist:
        if allow.scope == "contextual" and not rule.contextual:
            continue
        if allow.regex.search(candidate) is not None:
            return True
    for extra in ruleset.extra_allow:
        if extra.search(candidate) is not None:
            return True
    return False


def _confidence_rank(confidence: RuleConfidence) -> int:
    if confidence == "high":
        return 3
    if confidence == "medium":
        return 2
    return 1


def _resolve_overlaps(raw_matches: list[SecretMatch]) -> list[SecretMatch]:
    """Deterministically resolve and merge overlapping secret spans.

    - Prefer earlier start offset
    - On equal start, prefer higher confidence, then longer span, then lexical rule_id
    - Merge any overlapping span into [prev.start, max(prev.end, match.end)] so
      zero trailing secret characters ever leak, promoting higher-confidence metadata.
    """
    if len(raw_matches) <= 1:
        return raw_matches

    sorted_matches = sorted(
        raw_matches,
        key=lambda m: (
            m.start,
            -_confidence_rank(m.confidence),
            -(m.end - m.start),
            m.rule_id,
        ),
    )

    accepted: list[SecretMatch] = []
    for match in sorted_matches:
        if not accepted or match.start >= accepted[-1].end:
            accepted.append(
                SecretMatch(
                    rule_id=match.rule_id,
                    category=match.category,
                    start=match.start,
                    end=match.end,
                    confidence=match.confidence,
                )
            )
        else:
            prev = accepted[-1]
            if match.end > prev.end:
                prev.end = match.end
            if _confidence_rank(match.confidence) > _confidence_rank(prev.confidence):
                prev.rule_id = match.rule_id
                prev.category = match.category
                prev.confidence = match.confidence

    return accepted


def _scan_text_with_ruleset(text: str, ruleset: _CompiledRuleSet) -> ScanTextResult:
    if not text:
        return ScanTextResult(matched=False, matches=[])

    raw_matches: list[SecretMatch] = []

    for rule in ruleset.rules:
        for m in rule.regex.finditer(text):
            if m.start() == m.end():
                continue

            if rule.capture_group is not None and rule.capture_group > 0:
                try:
                    candidate = m.group(rule.capture_group)
                    start, end = m.span(rule.capture_group)
                except IndexError:
                    continue
                if candidate is None or start < 0 or end < 0:
                    continue
            else:
                candidate = m.group(0)
                start, end = m.span(0)

            if start == end:
                continue

            if (
                rule.min_entropy is not None
                and shannon_entropy(candidate) < rule.min_entropy
            ):
                continue

            if _is_allowlisted(candidate, rule, ruleset):
                continue

            raw_matches.append(
                SecretMatch(
                    rule_id=rule.id,
                    category=rule.category,
                    start=start,
                    end=end,
                    confidence=rule.confidence,
                )
            )

    matches = _resolve_overlaps(raw_matches)
    return ScanTextResult(matched=len(matches) > 0, matches=matches)


def _redact_text_with_ruleset(
    text: str, ruleset: _CompiledRuleSet
) -> RedactTextResult:
    scan_res = _scan_text_with_ruleset(text, ruleset)
    if not scan_res.matched:
        return RedactTextResult(text=text, matched=False, matches=[])

    parts: list[str] = []
    cursor = 0
    for match in scan_res.matches:
        if match.start > cursor:
            parts.append(text[cursor : match.start])
        parts.append(f"[REDACTED:{match.rule_id}]")
        cursor = match.end
    if cursor < len(text):
        parts.append(text[cursor:])

    return RedactTextResult(
        text="".join(parts),
        matched=True,
        matches=scan_res.matches,
    )


def scan_text(
    text: str,
    options: SecretScanOptions | Mapping[str, Any] | None = None,
    *,
    extra_rules: Sequence[SecretRuleSpec | Mapping[str, Any]] | None = None,
    disable_rules: Sequence[str] | None = None,
    allow_patterns: Sequence[re.Pattern[str] | str] | None = None,
) -> ScanTextResult:
    """Scan a string for secrets. Never returns raw secret text in match metadata."""
    if not text:
        return ScanTextResult(matched=False, matches=[])
    opts = coerce_secret_scan_options(
        options,
        extra_rules=extra_rules,
        disable_rules=disable_rules,
        allow_patterns=allow_patterns,
    )
    return _scan_text_with_ruleset(text, _build_ruleset(opts))


def _to_underscore_boundary_rule(
    rule: CompiledSecretRule,
) -> CompiledSecretRule | None:
    pat = rule.pattern
    changed = False
    if pat.startswith(r"\b"):
        pat = r"(?<![A-Za-z0-9])" + pat[2:]
        changed = True
    if pat.endswith(r"\b"):
        pat = pat[:-2] + r"(?![A-Za-z0-9])"
        changed = True
    if not changed:
        return None
    return compile_secret_rule(
        SecretRuleSpec(
            id=rule.id,
            category=rule.category,
            description=rule.description,
            pattern=pat,
            flags=rule.flags,
            confidence=rule.confidence,
            capture_group=rule.capture_group,
            min_entropy=rule.min_entropy,
            mask_hint=rule.mask_hint,
        )
    )


def _build_underscore_ruleset(
    base_ruleset: _CompiledRuleSet, is_default: bool
) -> _CompiledRuleSet:
    global _default_underscore_compiled
    if is_default:
        if _default_underscore_compiled is None:
            converted_rules = tuple(
                conv
                for r in base_ruleset.rules
                for conv in (_to_underscore_boundary_rule(r),)
                if conv is not None
            )
            _default_underscore_compiled = _CompiledRuleSet(
                rules=converted_rules,
                allowlist=base_ruleset.allowlist,
                extra_allow=base_ruleset.extra_allow,
            )
        return _default_underscore_compiled

    converted_custom = tuple(
        conv
        for r in base_ruleset.rules
        for conv in (_to_underscore_boundary_rule(r),)
        if conv is not None
    )
    return _CompiledRuleSet(
        rules=converted_custom,
        allowlist=base_ruleset.allowlist,
        extra_allow=base_ruleset.extra_allow,
    )


def redact_text(
    text: str,
    options: SecretScanOptions | Mapping[str, Any] | None = None,
    *,
    extra_rules: Sequence[SecretRuleSpec | Mapping[str, Any]] | None = None,
    disable_rules: Sequence[str] | None = None,
    allow_patterns: Sequence[re.Pattern[str] | str] | None = None,
) -> RedactTextResult:
    """Replace detected secrets in a string with deterministic `[REDACTED:<ruleId>]` markers."""
    if not text:
        return RedactTextResult(text=text, matched=False, matches=[])
    opts = coerce_secret_scan_options(
        options,
        extra_rules=extra_rules,
        disable_rules=disable_rules,
        allow_patterns=allow_patterns,
    )
    return _redact_text_with_ruleset(text, _build_ruleset(opts))


def redact_text_with_underscore_boundaries(
    text: str,
    options: SecretScanOptions | Mapping[str, Any] | None = None,
    *,
    extra_rules: Sequence[SecretRuleSpec | Mapping[str, Any]] | None = None,
    disable_rules: Sequence[str] | None = None,
    allow_patterns: Sequence[re.Pattern[str] | str] | None = None,
) -> RedactTextResult:
    """Linear-time O(N) two-pass secret redaction that also catches `_`-bounded tokens."""
    if not text:
        return RedactTextResult(text=text, matched=False, matches=[])
    opts = coerce_secret_scan_options(
        options,
        extra_rules=extra_rules,
        disable_rules=disable_rules,
        allow_patterns=allow_patterns,
    )
    has_custom = bool(
        opts.extra_rules or opts.disable_rules or opts.allow_patterns
    )
    base_ruleset = _build_ruleset(opts)
    pass1 = _scan_text_with_ruleset(text, base_ruleset)

    merged_matches = pass1.matches
    if "_" in text:
        underscore_ruleset = _build_underscore_ruleset(base_ruleset, not has_custom)
        pass2 = _scan_text_with_ruleset(text, underscore_ruleset)
        if pass2.matched:
            merged_matches = _resolve_overlaps([*pass1.matches, *pass2.matches])

    if not merged_matches:
        return RedactTextResult(text=text, matched=False, matches=[])

    parts: list[str] = []
    cursor = 0
    for match in merged_matches:
        if match.start > cursor:
            parts.append(text[cursor : match.start])
        parts.append(f"[REDACTED:{match.rule_id}]")
        cursor = match.end
    if cursor < len(text):
        parts.append(text[cursor:])

    return RedactTextResult(
        text="".join(parts),
        matched=True,
        matches=merged_matches,
    )


def scan_value(
    value: T,
    options: SecretScanOptions | Mapping[str, Any] | None = None,
    *,
    mode: SecretActionMode | None = None,
    extra_rules: Sequence[SecretRuleSpec | Mapping[str, Any]] | None = None,
    disable_rules: Sequence[str] | None = None,
    allow_patterns: Sequence[re.Pattern[str] | str] | None = None,
    max_depth: int | None = None,
) -> ScanValueResult[T]:
    """Cycle-safe, depth-bounded recursive walker that scans or redacts secrets across
    strings, dict keys & values, lists, tuples, sets, frozensets, bytes, bytearrays,
    and BaseException instances (including __cause__, __context__, __notes__, and ExceptionGroup).
    """
    opts = coerce_secret_scan_options(
        options,
        mode=mode,
        extra_rules=extra_rules,
        disable_rules=disable_rules,
        allow_patterns=allow_patterns,
        max_depth=max_depth,
    )
    eff_mode: SecretActionMode = opts.mode
    eff_max_depth = opts.max_depth
    ruleset = _build_ruleset(opts)

    findings: list[ValueSecretFinding] = []
    total_matches = 0

    seen_audit: set[int] = set()
    cloned_refs: dict[int, Any] = {}
    backpatches: dict[int, list[Callable[[Any], None]]] = {}
    # Keep references alive so Python cannot reuse id() during the traversal.
    keepalive: list[Any] = []

    def register_backpatch(placeholder: Any, fn: Callable[[Any], None]) -> None:
        if isinstance(placeholder, _CyclePlaceholder):
            backpatches.setdefault(id(placeholder), []).append(fn)

    def resolve_backpatches(placeholder: _CyclePlaceholder, real_obj: Any) -> None:
        for fn in backpatches.pop(id(placeholder), ()):
            try:
                fn(real_obj)
            except Exception:
                pass

    def scan_key_label(key: str, parent_path: str) -> tuple[str, str]:
        nonlocal total_matches
        key_res = _redact_text_with_ruleset(key, ruleset)
        safe_label = key_res.text if key_res.matched else key
        if key_res.matched:
            findings.append(
                ValueSecretFinding(
                    field_path=f"{parent_path}.{safe_label}" if parent_path else safe_label,
                    matches=key_res.matches,
                )
            )
            total_matches += len(key_res.matches)
        out_key = safe_label if eff_mode == "redact" else key
        return safe_label, out_key

    def _walk_bytes_like(
        raw_bytes: bytes,
        field_path: str,
        orig_node: Any,
        kind: Literal["bytes", "bytearray", "memoryview"],
    ) -> Any:
        nonlocal total_matches
        decoded = raw_bytes.decode("utf-8", errors="replace")
        if eff_mode == "redact":
            res = _redact_text_with_ruleset(decoded, ruleset)
            if res.matched:
                findings.append(
                    ValueSecretFinding(field_path=field_path, matches=res.matches)
                )
                total_matches += len(res.matches)
                encoded = res.text.encode("utf-8")
                if kind == "bytearray":
                    return bytearray(encoded)
                if kind == "memoryview":
                    return memoryview(encoded)
                return encoded
            return orig_node
        scan_res = _scan_text_with_ruleset(decoded, ruleset)
        if scan_res.matched:
            findings.append(
                ValueSecretFinding(field_path=field_path, matches=scan_res.matches)
            )
            total_matches += len(scan_res.matches)
        return orig_node

    def _is_walkable_custom_object(node: Any) -> bool:
        if isinstance(node, _SKIP_OBJECT_TYPES):
            return False
        if isinstance(node, enum.Enum):
            return False
        if dataclasses.is_dataclass(node) and not isinstance(node, type):
            return True
        if _get_instance_dict(node) is not None:
            return True
        if _collect_slot_names(node) or _collect_public_properties(node):
            return True
        if _safe_get_model_dump(node) is not None:
            return True
        return False

    def walk(node: Any, field_path: str, depth: int) -> Any:
        nonlocal total_matches

        if isinstance(node, str):
            if eff_mode == "redact":
                res = _redact_text_with_ruleset(node, ruleset)
                if res.matched:
                    findings.append(
                        ValueSecretFinding(field_path=field_path, matches=res.matches)
                    )
                    total_matches += len(res.matches)
                return res.text
            scan_res = _scan_text_with_ruleset(node, ruleset)
            if scan_res.matched:
                findings.append(
                    ValueSecretFinding(field_path=field_path, matches=scan_res.matches)
                )
                total_matches += len(scan_res.matches)
            return node

        if node is None or isinstance(node, (bool, int, float, complex)):
            return node

        if isinstance(node, bytes):
            return _walk_bytes_like(node, field_path, node, "bytes")

        if isinstance(node, bytearray):
            return _walk_bytes_like(bytes(node), field_path, node, "bytearray")

        if isinstance(node, memoryview):
            return _walk_bytes_like(node.tobytes(), field_path, node, "memoryview")

        if isinstance(node, _SKIP_OBJECT_TYPES):
            return node

        if isinstance(node, enum.Enum):
            val_before = total_matches
            walked_enum_val = walk(
                node.value,
                f"{field_path}.value" if field_path else "value",
                depth + 1,
            )
            if eff_mode == "redact" and total_matches > val_before:
                return walked_enum_val
            return node

        is_mapping = isinstance(node, collections.abc.Mapping)
        is_sequence = isinstance(node, collections.abc.Sequence)
        is_builtin_container = isinstance(
            node, (dict, list, tuple, set, frozenset, BaseException)
        )
        is_custom = (
            not is_builtin_container
            and not is_mapping
            and not is_sequence
            and _is_walkable_custom_object(node)
        )

        if not (is_builtin_container or is_mapping or is_sequence or is_custom):
            return node

        if depth > eff_max_depth:
            findings.append(
                ValueSecretFinding(
                    field_path=field_path,
                    matches=[
                        SecretMatch(
                            rule_id="max_scan_depth_exceeded",
                            category="generic",
                            start=0,
                            end=0,
                            confidence="high",
                        )
                    ],
                )
            )
            total_matches += 1
            return "[REDACTED:max_scan_depth_exceeded]" if eff_mode == "redact" else node

        node_id = id(node)
        if eff_mode == "redact":
            if node_id in cloned_refs:
                return cloned_refs[node_id]
        else:
            if node_id in seen_audit:
                return node
            seen_audit.add(node_id)
        keepalive.append(node)

        if isinstance(node, BaseException):
            return _walk_exception(node, field_path, depth, node_id)

        if isinstance(node, list):
            if eff_mode == "redact":
                out_list: list[Any] = []
                cloned_refs[node_id] = out_list
                for i, item in enumerate(node):
                    child_path = f"{field_path}[{i}]" if field_path else f"[{i}]"
                    walked_item = walk(item, child_path, depth + 1)
                    out_list.append(walked_item)
                    for ph in _collect_placeholders(walked_item):
                        def _patch_list(
                            real: Any,
                            lst: list[Any] = out_list,
                            idx: int = i,
                            ph_ref: _CyclePlaceholder = ph,
                        ) -> None:
                            lst[idx] = _replace_placeholder(lst[idx], ph_ref, real)

                        register_backpatch(ph, _patch_list)
                return out_list
            for i, item in enumerate(node):
                child_path = f"{field_path}[{i}]" if field_path else f"[{i}]"
                walk(item, child_path, depth + 1)
            return node

        if isinstance(node, tuple):
            if eff_mode == "redact":
                placeholder = _CyclePlaceholder("<cyclic tuple>")
                cloned_refs[node_id] = placeholder
                walked_items = [
                    walk(
                        item,
                        f"{field_path}[{i}]" if field_path else f"[{i}]",
                        depth + 1,
                    )
                    for i, item in enumerate(node)
                ]
                out_tuple: tuple[Any, ...]
                if hasattr(node, "_fields"):
                    try:
                        out_tuple = type(node)(*walked_items)
                    except Exception:
                        out_tuple = tuple(walked_items)
                else:
                    out_tuple = tuple(walked_items)
                cloned_refs[node_id] = out_tuple
                resolve_backpatches(placeholder, out_tuple)
                for ph in _collect_placeholders(out_tuple):
                    def _patch_cached_tuple(
                        real: Any,
                        nid: int = node_id,
                        ph_ref: _CyclePlaceholder = ph,
                    ) -> None:
                        if nid in cloned_refs:
                            cloned_refs[nid] = _replace_placeholder(
                                cloned_refs[nid], ph_ref, real
                            )

                    register_backpatch(ph, _patch_cached_tuple)
                return out_tuple

            for i, item in enumerate(node):
                child_path = f"{field_path}[{i}]" if field_path else f"[{i}]"
                walk(item, child_path, depth + 1)
            return node

        if isinstance(node, set):
            if eff_mode == "redact":
                out_set: set[Any] = set()
                cloned_refs[node_id] = out_set
                for i, item in enumerate(node):
                    child_path = f"{field_path}[{i}]" if field_path else f"[{i}]"
                    walked_item = walk(item, child_path, depth + 1)
                    out_set.add(walked_item)
                    phs = _collect_placeholders(walked_item)
                    if phs:
                        holder = [walked_item]
                        for ph in phs:
                            def _patch_set(
                                real: Any,
                                s: set[Any] = out_set,
                                box: list[Any] = holder,
                                ph_ref: _CyclePlaceholder = ph,
                            ) -> None:
                                old = box[0]
                                new = _replace_placeholder(old, ph_ref, real)
                                if new is not old:
                                    s.discard(old)
                                    box[0] = new
                                    try:
                                        s.add(new)
                                    except TypeError:
                                        pass

                            register_backpatch(ph, _patch_set)
                return out_set
            for i, item in enumerate(node):
                child_path = f"{field_path}[{i}]" if field_path else f"[{i}]"
                walk(item, child_path, depth + 1)
            return node

        if isinstance(node, frozenset):
            if eff_mode == "redact":
                cloned_refs[node_id] = frozenset()
                walked_set_items = [
                    walk(
                        item,
                        f"{field_path}[{i}]" if field_path else f"[{i}]",
                        depth + 1,
                    )
                    for i, item in enumerate(node)
                ]
                out_fset = frozenset(walked_set_items)
                cloned_refs[node_id] = out_fset
                return out_fset
            for i, item in enumerate(node):
                child_path = f"{field_path}[{i}]" if field_path else f"[{i}]"
                walk(item, child_path, depth + 1)
            return node

        if isinstance(node, dict) or is_mapping:
            if eff_mode == "redact":
                out_dict: dict[Any, Any] = {}
                target_map_box: list[Any] = [out_dict]
                map_placeholder: _CyclePlaceholder | None = None
                if type(node) is dict:
                    cloned_refs[node_id] = out_dict
                else:
                    map_placeholder = _CyclePlaceholder(
                        f"<cyclic {type(node).__name__}>"
                    )
                    cloned_refs[node_id] = map_placeholder
                for idx, (k, v) in enumerate(node.items()):
                    if isinstance(k, str):
                        safe_label, out_key = scan_key_label(k, field_path)
                        child_path = (
                            f"{field_path}.{safe_label}" if field_path else safe_label
                        )
                    else:
                        key_path = (
                            f"{field_path}.<key:{idx}>" if field_path else f"<key:{idx}>"
                        )
                        out_key = walk(k, key_path, depth + 1)
                        child_path = (
                            f"{field_path}.<val:{idx}>" if field_path else f"<val:{idx}>"
                        )
                    walked_val = walk(v, child_path, depth + 1)
                    out_dict[out_key] = walked_val
                    for ph in _collect_placeholders(walked_val):
                        def _patch_dict(
                            real: Any,
                            dbox: list[Any] = target_map_box,
                            key_ref: Any = out_key,
                            ph_ref: _CyclePlaceholder = ph,
                        ) -> None:
                            d = dbox[0]
                            d[key_ref] = _replace_placeholder(d[key_ref], ph_ref, real)

                        register_backpatch(ph, _patch_dict)
                if type(node) is dict:
                    return out_dict
                final_map: Any
                if isinstance(node, types.MappingProxyType):
                    final_map = types.MappingProxyType(out_dict)
                else:
                    try:
                        final_map = type(node)(out_dict)
                        target_map_box[0] = final_map
                    except Exception:
                        final_map = out_dict
                cloned_refs[node_id] = final_map
                if map_placeholder is not None:
                    resolve_backpatches(map_placeholder, final_map)
                return final_map

            for idx, (k, v) in enumerate(node.items()):
                if isinstance(k, str):
                    safe_label, _ = scan_key_label(k, field_path)
                    child_path = (
                        f"{field_path}.{safe_label}" if field_path else safe_label
                    )
                else:
                    key_path = (
                        f"{field_path}.<key:{idx}>" if field_path else f"<key:{idx}>"
                    )
                    walk(k, key_path, depth + 1)
                    child_path = (
                        f"{field_path}.<val:{idx}>" if field_path else f"<val:{idx}>"
                    )
                walk(v, child_path, depth + 1)
            return node

        if is_sequence:
            if eff_mode == "redact":
                seq_placeholder = _CyclePlaceholder(f"<cyclic {type(node).__name__}>")
                cloned_refs[node_id] = seq_placeholder
                out_seq: list[Any] = []
                seq_box: list[Any] = [out_seq]
                for i, item in enumerate(node):
                    child_path = f"{field_path}[{i}]" if field_path else f"[{i}]"
                    walked_item = walk(item, child_path, depth + 1)
                    out_seq.append(walked_item)
                    for ph in _collect_placeholders(walked_item):
                        def _patch_seq(
                            real: Any,
                            sbox: list[Any] = seq_box,
                            idx: int = i,
                            ph_ref: _CyclePlaceholder = ph,
                        ) -> None:
                            seq = sbox[0]
                            seq[idx] = _replace_placeholder(seq[idx], ph_ref, real)

                        register_backpatch(ph, _patch_seq)
                final_seq: Any
                try:
                    final_seq = type(node)(out_seq)
                    seq_box[0] = final_seq
                except Exception:
                    final_seq = out_seq
                cloned_refs[node_id] = final_seq
                resolve_backpatches(seq_placeholder, final_seq)
                return final_seq
            for i, item in enumerate(node):
                child_path = f"{field_path}[{i}]" if field_path else f"[{i}]"
                walk(item, child_path, depth + 1)
            return node

        if is_custom:
            return _walk_custom_object(node, field_path, depth, node_id)

        return node

    def _walk_custom_object(
        node: Any, field_path: str, depth: int, node_id: int
    ) -> Any:
        cls = type(node)
        is_dc = dataclasses.is_dataclass(node) and not isinstance(node, type)

        storage_names: list[str] = []
        storage_seen: set[str] = set()
        if is_dc:
            for f in dataclasses.fields(node):
                if f.name not in storage_seen:
                    storage_seen.add(f.name)
                    storage_names.append(f.name)

        raw_dict = _get_instance_dict(node)
        dunder_dict_items: list[tuple[str, Any]] = []
        if isinstance(raw_dict, dict):
            for k, v in raw_dict.items():
                if not isinstance(k, str):
                    continue
                if k.startswith("__") and k.endswith("__"):
                    dunder_dict_items.append((k, v))
                    continue
                if k not in storage_seen:
                    storage_seen.add(k)
                    storage_names.append(k)

        for slot in _collect_slot_names(node):
            if slot not in storage_seen:
                storage_seen.add(slot)
                storage_names.append(slot)

        model_fields = getattr(cls, "model_fields", None)
        if isinstance(model_fields, Mapping):
            for mf in model_fields:
                if isinstance(mf, str) and mf not in storage_seen:
                    storage_seen.add(mf)
                    storage_names.append(mf)

        prop_names = [
            p for p in _collect_public_properties(node) if p not in storage_seen
        ]

        if eff_mode != "redact":
            walked_obj_ids: set[int] = set()
            pydantic_extra_keys: set[str] = set()
            for name in storage_names:
                if isinstance(raw_dict, dict) and name in raw_dict:
                    raw_val = raw_dict[name]
                else:
                    try:
                        raw_val = getattr(node, name)
                    except Exception:
                        continue
                if name == "__pydantic_fields_set__":
                    # Field names set is structural metadata, not secret values.
                    walked_obj_ids.add(id(raw_val))
                    continue
                if name == "__pydantic_extra__" and isinstance(raw_val, Mapping):
                    pydantic_extra_keys.update(str(ek) for ek in raw_val.keys())
                safe_label, _ = scan_key_label(name, field_path)
                child_path = f"{field_path}.{safe_label}" if field_path else safe_label
                walk(raw_val, child_path, depth + 1)
                walked_obj_ids.add(id(raw_val))

            for prop in prop_names:
                try:
                    prop_val = getattr(node, prop)
                except Exception:
                    continue
                if id(prop_val) in walked_obj_ids:
                    continue
                safe_label, _ = scan_key_label(prop, field_path)
                child_path = f"{field_path}.{safe_label}" if field_path else safe_label
                walk(prop_val, child_path, depth + 1)

            model_dump_fn = _safe_get_model_dump(node)
            if callable(model_dump_fn):
                try:
                    dumped = model_dump_fn()
                except Exception:
                    dumped = None
                if isinstance(dumped, Mapping):
                    for k, v in dumped.items():
                        k_str = str(k)
                        if (
                            k_str in storage_seen
                            or k_str in prop_names
                            or k_str in pydantic_extra_keys
                        ):
                            continue
                        safe_label, _ = scan_key_label(k_str, field_path)
                        child_path = (
                            f"{field_path}.{safe_label}" if field_path else safe_label
                        )
                        walk(v, child_path, depth + 1)
            return node

        # Redact mode: always register a _CyclePlaceholder BEFORE recursing so that
        # if a subsequent property/model_dump triggers needs_dict_fallback, every
        # nested cyclic reference resolves to final_obj (never an unredacted clone).
        placeholder = _CyclePlaceholder(f"<cyclic {cls.__name__}>")
        cloned_refs[node_id] = placeholder

        cloned: Any = None
        try:
            cloned = object.__new__(cls)
        except Exception:
            cloned = None

        if cloned is not None:
            for dk, dv in dunder_dict_items:
                try:
                    object.__setattr__(cloned, dk, dv)
                except Exception:
                    pass

        needs_dict_fallback = cloned is None
        scrubbed_public: dict[str, Any] = {}
        scrubbed_all: dict[str, Any] = {}
        walked_storage_ids: dict[int, tuple[Any, bool]] = {}
        pydantic_extra_keys_red: set[str] = set()

        def _register_dict_ph_patches(target_dict: dict[str, Any], key_ref: str, val: Any) -> None:
            for ph in _collect_placeholders(val):
                def _patch_entry(
                    real: Any,
                    d: dict[str, Any] = target_dict,
                    k: str = key_ref,
                    ph_ref: _CyclePlaceholder = ph,
                ) -> None:
                    d[k] = _replace_placeholder(d[k], ph_ref, real)

                register_backpatch(ph, _patch_entry)

        for name in storage_names:
            if isinstance(raw_dict, dict) and name in raw_dict:
                raw_val = raw_dict[name]
            else:
                try:
                    raw_val = getattr(node, name)
                except Exception:
                    continue

            if name == "__pydantic_fields_set__":
                # Preserve Pydantic v2 field-names set without scanning field names as secrets.
                preserved_set = set(raw_val) if isinstance(raw_val, set) else raw_val
                walked_storage_ids[id(raw_val)] = (preserved_set, False)
                if cloned is not None:
                    try:
                        object.__setattr__(cloned, name, preserved_set)
                    except Exception:
                        pass
                continue

            if name == "__pydantic_extra__" and isinstance(raw_val, Mapping):
                pydantic_extra_keys_red.update(str(ek) for ek in raw_val.keys())

            safe_label, out_name = scan_key_label(name, field_path)
            child_path = f"{field_path}.{safe_label}" if field_path else safe_label
            matches_before = total_matches
            walked_val = walk(raw_val, child_path, depth + 1)
            attr_matched = total_matches > matches_before
            walked_storage_ids[id(raw_val)] = (walked_val, attr_matched)

            scrubbed_all[out_name] = walked_val
            _register_dict_ph_patches(scrubbed_all, out_name, walked_val)
            if not out_name.startswith("_"):
                scrubbed_public[out_name] = walked_val
                _register_dict_ph_patches(scrubbed_public, out_name, walked_val)

            if cloned is not None:
                try:
                    object.__setattr__(cloned, out_name, walked_val)
                    for ph in _collect_placeholders(walked_val):
                        def _patch_obj_attr(
                            real: Any,
                            target: Any = cloned,
                            attr: str = out_name,
                            ph_ref: _CyclePlaceholder = ph,
                        ) -> None:
                            cur = object.__getattribute__(target, attr)
                            object.__setattr__(
                                target, attr, _replace_placeholder(cur, ph_ref, real)
                            )

                        register_backpatch(ph, _patch_obj_attr)
                except Exception:
                    if attr_matched:
                        needs_dict_fallback = True

        for prop in prop_names:
            try:
                raw_prop = getattr(node, prop)
            except Exception:
                continue
            safe_label, out_prop = scan_key_label(prop, field_path)
            child_path = f"{field_path}.{safe_label}" if field_path else safe_label
            if id(raw_prop) in walked_storage_ids:
                walked_prop, prop_matched = walked_storage_ids[id(raw_prop)]
            else:
                matches_before = total_matches
                walked_prop = walk(raw_prop, child_path, depth + 1)
                prop_matched = total_matches > matches_before

            scrubbed_all[out_prop] = walked_prop
            _register_dict_ph_patches(scrubbed_all, out_prop, walked_prop)
            scrubbed_public[out_prop] = walked_prop
            _register_dict_ph_patches(scrubbed_public, out_prop, walked_prop)

            if prop_matched and cloned is not None:
                try:
                    cloned_prop_val = getattr(cloned, prop)
                except Exception:
                    needs_dict_fallback = True
                    continue
                if not _values_equal(cloned_prop_val, walked_prop):
                    try:
                        setattr(cloned, prop, walked_prop)
                        for ph in _collect_placeholders(walked_prop):
                            def _patch_prop(
                                real: Any,
                                target: Any = cloned,
                                attr: str = prop,
                                ph_ref: _CyclePlaceholder = ph,
                            ) -> None:
                                cur = getattr(target, attr)
                                setattr(
                                    target, attr, _replace_placeholder(cur, ph_ref, real)
                                )

                            register_backpatch(ph, _patch_prop)
                    except Exception:
                        needs_dict_fallback = True

        model_dump_fn = _safe_get_model_dump(node)
        if callable(model_dump_fn):
            try:
                dumped = model_dump_fn()
            except Exception:
                dumped = None
            if isinstance(dumped, Mapping):
                for k, v in dumped.items():
                    k_str = str(k)
                    if (
                        k_str in storage_seen
                        or k_str in prop_names
                        or k_str in pydantic_extra_keys_red
                    ):
                        continue
                    safe_label, out_k = scan_key_label(k_str, field_path)
                    child_path = (
                        f"{field_path}.{safe_label}" if field_path else safe_label
                    )
                    matches_before = total_matches
                    walked_v = walk(v, child_path, depth + 1)
                    scrubbed_all[out_k] = walked_v
                    _register_dict_ph_patches(scrubbed_all, out_k, walked_v)
                    if not out_k.startswith("_"):
                        scrubbed_public[out_k] = walked_v
                        _register_dict_ph_patches(scrubbed_public, out_k, walked_v)
                    if total_matches > matches_before:
                        needs_dict_fallback = True

        final_obj: Any = (
            (scrubbed_public if scrubbed_public else scrubbed_all)
            if needs_dict_fallback
            else cloned
        )
        cloned_refs[node_id] = final_obj
        resolve_backpatches(placeholder, final_obj)
        return final_obj

    def _walk_exception(
        exc: BaseException, field_path: str, depth: int, node_id: int
    ) -> BaseException:
        is_group = _BASE_EXCEPTION_GROUP is not None and isinstance(
            exc, _BASE_EXCEPTION_GROUP
        )
        c_attrs = _collect_exception_c_attrs(exc)

        if eff_mode != "redact":
            walked_arg_ids: set[int] = set()
            if is_group:
                msg_path = f"{field_path}.message" if field_path else "message"
                try:
                    raw_msg = getattr(exc, "message", "")
                except Exception:
                    raw_msg = ""
                walk(raw_msg, msg_path, depth + 1)
                walked_arg_ids.add(id(raw_msg))
                try:
                    raw_subs_audit = getattr(exc, "exceptions", ())
                except Exception:
                    raw_subs_audit = ()
                for i, sub in enumerate(raw_subs_audit):
                    sub_path = (
                        f"{field_path}.exceptions[{i}]"
                        if field_path
                        else f"exceptions[{i}]"
                    )
                    walk(sub, sub_path, depth + 1)
            else:
                for i, arg in enumerate(exc.args):
                    arg_path = (
                        f"{field_path}.args[{i}]" if field_path else f"args[{i}]"
                    )
                    walk(arg, arg_path, depth + 1)
                    walked_arg_ids.add(id(arg))

            for attr in c_attrs:
                try:
                    raw_val = getattr(exc, attr, _MISSING)
                except Exception:
                    continue
                if raw_val is _MISSING or raw_val is None:
                    continue
                if id(raw_val) in walked_arg_ids:
                    continue
                attr_path = f"{field_path}.{attr}" if field_path else attr
                walk(raw_val, attr_path, depth + 1)

            try:
                notes = getattr(exc, "__notes__", None)
            except Exception:
                notes = None
            if isinstance(notes, list):
                for i, note in enumerate(notes):
                    note_path = (
                        f"{field_path}.__notes__[{i}]"
                        if field_path
                        else f"__notes__[{i}]"
                    )
                    walk(note, note_path, depth + 1)

            if exc.__cause__ is not None:
                cause_path = f"{field_path}.__cause__" if field_path else "__cause__"
                walk(exc.__cause__, cause_path, depth + 1)
            if exc.__context__ is not None:
                ctx_path = f"{field_path}.__context__" if field_path else "__context__"
                walk(exc.__context__, ctx_path, depth + 1)

            exc_dict = _get_instance_dict(exc)
            if isinstance(exc_dict, dict):
                for key, val in exc_dict.items():
                    if key == "__notes__":
                        continue
                    safe_label, _ = scan_key_label(str(key), field_path)
                    child_path = (
                        f"{field_path}.{safe_label}" if field_path else safe_label
                    )
                    walk(val, child_path, depth + 1)
            return exc

        cls = type(exc)
        placeholder = _CyclePlaceholder(f"<cyclic {cls.__name__}>")
        cloned_refs[node_id] = placeholder

        cloned: BaseException
        arg_scrubbed_map: dict[int, tuple[Any, bool]] = {}

        if is_group:
            msg_path = f"{field_path}.message" if field_path else "message"
            try:
                raw_msg = getattr(exc, "message", "")
            except Exception:
                raw_msg = ""
            msg_before = total_matches
            scrubbed_msg = walk(raw_msg, msg_path, depth + 1)
            arg_scrubbed_map[id(raw_msg)] = (scrubbed_msg, total_matches > msg_before)

            try:
                raw_subs = getattr(exc, "exceptions", ())
            except Exception:
                raw_subs = ()
            scrubbed_subs: list[BaseException] = []
            for i, sub in enumerate(raw_subs):
                sub_path = (
                    f"{field_path}.exceptions[{i}]"
                    if field_path
                    else f"exceptions[{i}]"
                )
                walked_sub = walk(sub, sub_path, depth + 1)
                if isinstance(walked_sub, BaseException):
                    scrubbed_subs.append(walked_sub)
                else:
                    scrubbed_subs.append(Exception(str(walked_sub)))
            try:
                cloned = cls(scrubbed_msg, scrubbed_subs)
            except Exception:
                if (
                    isinstance(exc, Exception)
                    and _EXCEPTION_GROUP is not None
                    and all(isinstance(s, Exception) for s in scrubbed_subs)
                ):
                    cloned = _EXCEPTION_GROUP(str(scrubbed_msg), scrubbed_subs)
                else:
                    assert _BASE_EXCEPTION_GROUP is not None
                    cloned = _BASE_EXCEPTION_GROUP(str(scrubbed_msg), scrubbed_subs)
        elif isinstance(exc, (UnicodeError, OSError, SyntaxError)):
            scrubbed_args_list: list[Any] = []
            for i, arg in enumerate(exc.args):
                arg_before = total_matches
                walked_arg = walk(
                    arg,
                    f"{field_path}.args[{i}]" if field_path else f"args[{i}]",
                    depth + 1,
                )
                arg_scrubbed_map[id(arg)] = (walked_arg, total_matches > arg_before)
                scrubbed_args_list.append(walked_arg)

            scrubbed_args = tuple(scrubbed_args_list)
            try:
                cloned = cls(*scrubbed_args)
            except Exception:
                if isinstance(exc, OSError):
                    try:
                        cloned = OSError(*scrubbed_args)
                    except Exception:
                        cloned = Exception(*scrubbed_args)
                else:
                    cloned = Exception(*scrubbed_args)
        else:
            scrubbed_args_list = []
            for i, arg in enumerate(exc.args):
                arg_before = total_matches
                walked_arg = walk(
                    arg,
                    f"{field_path}.args[{i}]" if field_path else f"args[{i}]",
                    depth + 1,
                )
                arg_scrubbed_map[id(arg)] = (walked_arg, total_matches > arg_before)
                scrubbed_args_list.append(walked_arg)
            scrubbed_args = tuple(scrubbed_args_list)

            try:
                pre_allocated = cls.__new__(cls)
                pre_allocated.args = scrubbed_args
                cloned = pre_allocated
            except Exception:
                try:
                    cloned = cls(*scrubbed_args)
                except Exception:
                    cloned = Exception(*scrubbed_args)

        cloned_box: list[BaseException] = [cloned]

        # Backpatch any placeholders (direct or nested inside tuples) sitting in cloned.args
        for ph in _collect_placeholders(cloned.args):
            def _patch_exc_args(
                real: Any,
                target_ref: list[BaseException] = cloned_box,
                ph_ref: _CyclePlaceholder = ph,
            ) -> None:
                target = target_ref[0]
                target.args = _replace_placeholder(target.args, ph_ref, real)

            register_backpatch(ph, _patch_exc_args)

        # Scrub C-level exception attributes (OSError filename/filename2/strerror, ImportError name/path,
        # SyntaxError text/msg, AttributeError/NameError name/obj, UnicodeError object/reason,
        # StopIteration value, and __slots__)
        for attr in c_attrs:
            try:
                raw_val = getattr(exc, attr, _MISSING)
            except Exception:
                continue
            if raw_val is _MISSING or raw_val is None:
                continue
            if id(raw_val) in arg_scrubbed_map:
                walked_attr, attr_matched = arg_scrubbed_map[id(raw_val)]
            else:
                attr_before = total_matches
                attr_path = f"{field_path}.{attr}" if field_path else attr
                walked_attr = walk(raw_val, attr_path, depth + 1)
                attr_matched = total_matches > attr_before

            try:
                setattr(cloned, attr, walked_attr)
                for ph in _collect_placeholders(walked_attr):
                    def _patch_c_attr(
                        real: Any,
                        target_ref: list[BaseException] = cloned_box,
                        attr_ref: str = attr,
                        ph_ref: _CyclePlaceholder = ph,
                    ) -> None:
                        target = target_ref[0]
                        cur = getattr(target, attr_ref, _MISSING)
                        if cur is not _MISSING:
                            setattr(
                                target,
                                attr_ref,
                                _replace_placeholder(cur, ph_ref, real),
                            )

                    register_backpatch(ph, _patch_c_attr)
            except (AttributeError, TypeError):
                if attr_matched:
                    try:
                        current_val = getattr(cloned, attr, _MISSING)
                    except Exception:
                        current_val = _MISSING
                    if _values_equal(current_val, raw_val):
                        cloned = Exception(*cloned.args)
                        cloned_box[0] = cloned

        try:
            notes = getattr(exc, "__notes__", None)
        except Exception:
            notes = None
        if isinstance(notes, list):
            scrubbed_notes: list[Any] = []
            for i, note in enumerate(notes):
                walked_note = walk(
                    note,
                    f"{field_path}.__notes__[{i}]"
                    if field_path
                    else f"__notes__[{i}]",
                    depth + 1,
                )
                scrubbed_notes.append(walked_note)
                for ph in _collect_placeholders(walked_note):
                    def _patch_note(
                        real: Any,
                        nlst: list[Any] = scrubbed_notes,
                        idx: int = i,
                        ph_ref: _CyclePlaceholder = ph,
                    ) -> None:
                        nlst[idx] = _replace_placeholder(nlst[idx], ph_ref, real)

                    register_backpatch(ph, _patch_note)
            try:
                cloned.__notes__ = scrubbed_notes  # type: ignore[attr-defined]
            except (AttributeError, TypeError):
                pass

        exc_dict = _get_instance_dict(exc)
        if isinstance(exc_dict, dict):
            for key, val in exc_dict.items():
                if key == "__notes__":
                    continue
                safe_label, out_key = scan_key_label(str(key), field_path)
                child_path = f"{field_path}.{safe_label}" if field_path else safe_label
                walked_val = walk(val, child_path, depth + 1)
                try:
                    cloned.__dict__[out_key] = walked_val
                    for ph in _collect_placeholders(walked_val):
                        def _patch_exc_dict(
                            real: Any,
                            target_ref: list[BaseException] = cloned_box,
                            key_ref: str = out_key,
                            ph_ref: _CyclePlaceholder = ph,
                        ) -> None:
                            target = target_ref[0]
                            d = _get_instance_dict(target)
                            if d is not None and key_ref in d:
                                d[key_ref] = _replace_placeholder(
                                    d[key_ref], ph_ref, real
                                )

                        register_backpatch(ph, _patch_exc_dict)
                except (AttributeError, TypeError):
                    pass

        if exc.__cause__ is not None:
            cause_path = f"{field_path}.__cause__" if field_path else "__cause__"
            walked_cause = walk(exc.__cause__, cause_path, depth + 1)
            if isinstance(walked_cause, _CyclePlaceholder):
                def _patch_cause(
                    real: Any, target_ref: list[BaseException] = cloned_box
                ) -> None:
                    target = target_ref[0]
                    prev_suppress = target.__suppress_context__
                    if isinstance(real, BaseException):
                        if real is not target:
                            try:
                                target.__cause__ = real
                                target.__suppress_context__ = prev_suppress
                            except (ValueError, TypeError):
                                pass
                    else:
                        try:
                            target.__cause__ = Exception(str(real))
                            target.__suppress_context__ = prev_suppress
                        except (ValueError, TypeError):
                            pass

                register_backpatch(walked_cause, _patch_cause)
            elif isinstance(walked_cause, BaseException):
                if walked_cause is not cloned:
                    try:
                        cloned.__cause__ = walked_cause
                    except (ValueError, TypeError):
                        pass
            else:
                cloned.__cause__ = Exception(str(walked_cause))

        if exc.__context__ is not None:
            ctx_path = f"{field_path}.__context__" if field_path else "__context__"
            walked_ctx = walk(exc.__context__, ctx_path, depth + 1)
            if isinstance(walked_ctx, _CyclePlaceholder):
                def _patch_context(
                    real: Any, target_ref: list[BaseException] = cloned_box
                ) -> None:
                    target = target_ref[0]
                    if isinstance(real, BaseException):
                        if real is not target:
                            try:
                                target.__context__ = real
                            except (ValueError, TypeError):
                                pass
                    else:
                        try:
                            target.__context__ = Exception(str(real))
                        except (ValueError, TypeError):
                            pass

                register_backpatch(walked_ctx, _patch_context)
            elif isinstance(walked_ctx, BaseException):
                if walked_ctx is not cloned:
                    try:
                        cloned.__context__ = walked_ctx
                    except (ValueError, TypeError):
                        pass
            else:
                cloned.__context__ = Exception(str(walked_ctx))

        cloned.__suppress_context__ = exc.__suppress_context__
        cloned.__traceback__ = exc.__traceback__
        cloned_refs[node_id] = cloned
        resolve_backpatches(placeholder, cloned)
        return cloned

    out_value = walk(value, "", 0)
    return ScanValueResult(
        value=out_value if eff_mode == "redact" else value,
        matched=total_matches > 0,
        findings=findings,
        total_matches=total_matches,
    )
