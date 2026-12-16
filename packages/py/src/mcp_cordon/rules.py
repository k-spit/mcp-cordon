"""Canonical ruleset loading and regex compilation for mcp-cordon."""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from importlib import resources
from typing import Any, Literal, Mapping

RuleConfidence = Literal["high", "medium", "low"]
AllowlistScope = Literal["all", "contextual"]


@dataclass(frozen=True)
class SecretRuleSpec:
    id: str
    category: str
    description: str
    pattern: str
    flags: str = "g"
    confidence: RuleConfidence = "high"
    capture_group: int | None = None
    min_entropy: float | None = None
    mask_hint: str | None = None


@dataclass(frozen=True)
class AllowlistRuleSpec:
    id: str
    description: str
    pattern: str
    flags: str = ""
    scope: AllowlistScope = "contextual"


@dataclass(frozen=True)
class RulesSpecV1:
    schema_version: Literal[1]
    rules: tuple[SecretRuleSpec, ...]
    allowlist: tuple[AllowlistRuleSpec, ...]
    description: str | None = None


@dataclass(frozen=True)
class CompiledSecretRule:
    id: str
    category: str
    description: str
    pattern: str
    flags: str
    confidence: RuleConfidence
    regex: re.Pattern[str]
    contextual: bool
    capture_group: int | None = None
    min_entropy: float | None = None
    mask_hint: str | None = None


@dataclass(frozen=True)
class CompiledAllowlistRule:
    id: str
    description: str
    pattern: str
    flags: str
    scope: AllowlistScope
    regex: re.Pattern[str]


_cached_spec: RulesSpecV1 | None = None


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    length = len(text)
    if length == 0:
        return 0.0

    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1

    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def _js_flags_to_re_flags(flags: str) -> int:
    # Match JS default ASCII word-boundary/shorthand semantics unless 'u' is requested.
    re_flags = 0 if "u" in flags else re.ASCII
    if "i" in flags:
        re_flags |= re.IGNORECASE
    if "m" in flags:
        re_flags |= re.MULTILINE
    if "s" in flags:
        re_flags |= re.DOTALL
    return re_flags


def _coerce_secret_rule_spec(rule: SecretRuleSpec | Mapping[str, Any]) -> SecretRuleSpec:
    if isinstance(rule, SecretRuleSpec):
        return rule
    if not isinstance(rule, Mapping):
        raise TypeError("mcp-cordon: secret rule must be a SecretRuleSpec or mapping.")

    capture_group = rule.get("capture_group", rule.get("captureGroup"))
    min_entropy = rule.get("min_entropy", rule.get("minEntropy"))
    mask_hint = rule.get("mask_hint", rule.get("maskHint"))

    return SecretRuleSpec(
        id=str(rule["id"]),
        category=str(rule.get("category", "custom")),
        description=str(rule.get("description", "")),
        pattern=str(rule["pattern"]),
        flags=str(rule.get("flags", "g")),
        confidence=rule.get("confidence", "high"),
        capture_group=int(capture_group) if capture_group is not None else None,
        min_entropy=float(min_entropy) if min_entropy is not None else None,
        mask_hint=str(mask_hint) if mask_hint is not None else None,
    )


def _coerce_allowlist_rule_spec(
    rule: AllowlistRuleSpec | Mapping[str, Any],
) -> AllowlistRuleSpec:
    if isinstance(rule, AllowlistRuleSpec):
        return rule
    if not isinstance(rule, Mapping):
        raise TypeError("mcp-cordon: allowlist rule must be an AllowlistRuleSpec or mapping.")

    scope = rule.get("scope", "contextual")
    if scope not in ("all", "contextual"):
        raise ValueError(f"mcp-cordon: invalid allowlist scope: {scope!r}")

    return AllowlistRuleSpec(
        id=str(rule["id"]),
        description=str(rule.get("description", "")),
        pattern=str(rule["pattern"]),
        flags=str(rule.get("flags", "")),
        scope=scope,
    )


def validate_rules_spec(spec: Any) -> RulesSpecV1:
    """Validate and normalize a raw rules.v1.json object into a RulesSpecV1."""
    if isinstance(spec, RulesSpecV1):
        return spec
    if not isinstance(spec, Mapping):
        raise ValueError("mcp-cordon: rules specification must be an object.")

    schema_version = spec.get("schemaVersion", spec.get("schema_version"))
    if schema_version != 1:
        raise ValueError(
            f"mcp-cordon: unsupported rules schemaVersion: {schema_version!r}"
        )

    raw_rules = spec.get("rules")
    raw_allowlist = spec.get("allowlist")
    if not isinstance(raw_rules, list) or not isinstance(raw_allowlist, list):
        raise ValueError(
            "mcp-cordon: rules spec must contain rules and allowlist arrays."
        )

    return RulesSpecV1(
        schema_version=1,
        description=spec.get("description"),
        rules=tuple(_coerce_secret_rule_spec(r) for r in raw_rules),
        allowlist=tuple(_coerce_allowlist_rule_spec(a) for a in raw_allowlist),
    )


def load_builtin_rules_spec() -> RulesSpecV1:
    """Load the bundled v1 secret detection ruleset offline via importlib.resources."""
    global _cached_spec
    if _cached_spec is not None:
        return _cached_spec

    raw_text = (
        resources.files("mcp_cordon.data")
        .joinpath("rules.v1.json")
        .read_text(encoding="utf-8")
    )
    parsed = json.loads(raw_text)
    _cached_spec = validate_rules_spec(parsed)
    return _cached_spec


def compile_secret_rule(
    rule: SecretRuleSpec | Mapping[str, Any],
) -> CompiledSecretRule:
    """Compile a SecretRuleSpec into a CompiledSecretRule."""
    spec = _coerce_secret_rule_spec(rule)
    compiled = re.compile(spec.pattern, _js_flags_to_re_flags(spec.flags))
    return CompiledSecretRule(
        id=spec.id,
        category=spec.category,
        description=spec.description,
        pattern=spec.pattern,
        flags=spec.flags,
        confidence=spec.confidence,
        regex=compiled,
        contextual=spec.confidence != "high",
        capture_group=spec.capture_group,
        min_entropy=spec.min_entropy,
        mask_hint=spec.mask_hint,
    )


def compile_allowlist_rule(
    rule: AllowlistRuleSpec | Mapping[str, Any],
) -> CompiledAllowlistRule:
    """Compile an AllowlistRuleSpec into a CompiledAllowlistRule."""
    spec = _coerce_allowlist_rule_spec(rule)
    cleaned_flags = spec.flags.replace("g", "").replace("y", "")
    compiled = re.compile(spec.pattern, _js_flags_to_re_flags(cleaned_flags))
    return CompiledAllowlistRule(
        id=spec.id,
        description=spec.description,
        pattern=spec.pattern,
        flags=spec.flags,
        scope=spec.scope,
        regex=compiled,
    )
