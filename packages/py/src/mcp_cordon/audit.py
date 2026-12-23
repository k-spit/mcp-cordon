"""Append-only, tamper-evident, zero-echo JSONL audit ledger sink and hash-chain/HMAC verifier."""

from __future__ import annotations

from contextlib import contextmanager
import errno
import hashlib
import hmac as hmac_mod
import json
import os
import re
import stat
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterator, Literal, Mapping, Sequence

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None  # type: ignore[assignment]

from .egress import compile_outbound_policy
from .lanes import coerce_lane_isolation_policy_options, parse_json_strict
from .paths import DEFAULT_DENY_GLOBS, coerce_path_policy_options, glob_to_regex
from .policy import (
    GuardOptions,
    ViolationAction,
    ViolationCategory,
    ViolationDirection,
    ViolationEvent,
    coerce_guard_options,
    coerce_tool_policy_options,
    coerce_untrusted_guard_options,
)
from .secrets import (
    coerce_secret_scan_options,
    redact_text_with_underscore_boundaries,
)

AUDIT_LEDGER_SCHEMA_VERSION = 1
AUDIT_GENESIS_PREV_HASH = "0" * 64

AUDIT_VERIFY_OK_EXIT_CODE = 0
AUDIT_VERIFY_FAILED_EXIT_CODE = 1
AUDIT_VERIFY_ERROR_EXIT_CODE = 2

AuditVerifyFailureCode = Literal[
    "EMPTY_LEDGER",
    "CORRUPTED_ENCODING",
    "TRUNCATED_OR_MALFORMED",
    "SCHEMA_INVALID",
    "SEQ_MISMATCH",
    "PREV_HASH_MISMATCH",
    "HASH_MISMATCH",
    "HMAC_INVALID",
]

_UNSET: Any = object()
_HEX64_LOWER_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_ISO_8601_TIMESTAMP_RE = re.compile(
    r"\A\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:(?:[0-5]\d|60)(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)\Z"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_WIN_DRIVE_PREFIX_RE = re.compile(r"\A[A-Za-z]:[\\/]")
_EMBEDDED_POSIX_PATH_RE = re.compile(
    r"(?:^|[\s:=(\"'`\[{<,;|])/[^\s\"'`)\]>},;|]+"
)
_EMBEDDED_TILDE_PATH_RE = re.compile(r"(?:^|[\s:=(\"'`\[{<,;|])~(?:[\\/]|$)")
_EMBEDDED_WIN_DRIVE_RE = re.compile(r"(?:^|[\s:=(\"'`\[{<,;|])[A-Za-z]:[\\/]")
_EMBEDDED_UNC_PATH_RE = re.compile(r"(?:^|[\s:=(\"'`\[{<,;|])\\\\[^\\\s\"'`]+\\")
_EMBEDDED_FILE_SCHEME_RE = re.compile(
    r"(?:^|[\s:=(\"'`\[{<,;|])file:(?:/|\\)", re.IGNORECASE
)
_DOT_DOT_SEGMENT_RE = re.compile(
    r"(?:^|[\s:=(\"'`\[{<,;|\\/])\.\.(?:[\\/\s\"'`)\]>},;|]|$)"
)
_ENCODED_SENSITIVE_PATH_RE = re.compile(r"%(?:25)*(?:2e|2f|5c|00)", re.IGNORECASE)
_TOKEN_SPLIT_RE = re.compile(r"[\s:=(\"'`\[{<,;|)\]>}]+")
_MAX_AUDIT_STRING_LENGTH = 256
_MAX_AUDIT_SCAN_WINDOW = 16_896
_AUDIT_LOCK_TIMEOUT_SEC = 15.0
_AUDIT_LOCK_STALE_SEC = 30.0
_AUDIT_LOCK_GRACE_SEC = 0.5

_VALID_CATEGORIES: frozenset[str] = frozenset(
    {
        "secret",
        "path",
        "project",
        "tool",
        "size",
        "egress",
        "download",
        "injection",
        "lane",
    }
)
_VALID_DIRECTIONS: frozenset[str] = frozenset({"inbound", "outbound", "error"})
_VALID_ACTIONS: frozenset[str] = frozenset(
    {"blocked", "redacted", "truncated", "audited"}
)
_EXPECTED_RECORD_KEYS: frozenset[str] = frozenset(
    {
        "schemaVersion",
        "seq",
        "timestamp",
        "ruleId",
        "category",
        "direction",
        "action",
        "toolName",
        "policyHash",
        "prevHash",
        "hash",
        "hmac",
    }
)

_COMPILED_DEFAULT_DENY_GLOBS = tuple(
    glob_to_regex(g, case_sensitive=False) for g in DEFAULT_DENY_GLOBS
)


class AuditLedgerError(ValueError):
    """Raised on audit ledger configuration, IO, or startup integrity errors."""

    def __init__(self, message: str, code: str = "AUDIT_LEDGER_ERROR") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class AuditLedgerRecord:
    """Immutable 12-field tamper-evident JSONL audit record."""

    schema_version: Literal[1]
    seq: int
    timestamp: str
    rule_id: str
    category: ViolationCategory
    direction: ViolationDirection
    action: ViolationAction
    tool_name: str | None
    policy_hash: str | None
    prev_hash: str
    hash: str
    hmac: str | None

    @property
    def schemaVersion(self) -> Literal[1]:
        return self.schema_version

    @property
    def ruleId(self) -> str:
        return self.rule_id

    @property
    def toolName(self) -> str | None:
        return self.tool_name

    @property
    def policyHash(self) -> str | None:
        return self.policy_hash

    @property
    def prevHash(self) -> str:
        return self.prev_hash

    def to_dict(self) -> dict[str, Any]:
        return {
            "schemaVersion": self.schema_version,
            "seq": self.seq,
            "timestamp": self.timestamp,
            "ruleId": self.rule_id,
            "category": self.category,
            "direction": self.direction,
            "action": self.action,
            "toolName": self.tool_name,
            "policyHash": self.policy_hash,
            "prevHash": self.prev_hash,
            "hash": self.hash,
            "hmac": self.hmac,
        }


@dataclass(frozen=True)
class AuditLedgerOptions:
    """Options for `AuditLedgerSink`."""

    file_path: str
    hmac_key: str | bytes | bytearray | memoryview | None = None
    policy_hash: str | None = _UNSET
    policy: GuardOptions | Mapping[str, Any] | None = None
    fsync: bool = False


@dataclass(frozen=True)
class VerifyAuditLedgerOptions:
    """Options for `verify_audit_ledger` / `verify_audit_ledger_text`."""

    hmac_key: str | bytes | bytearray | memoryview | None = None
    allow_empty: bool = False
    allow_unverified_hmac: bool = False


@dataclass(frozen=True)
class AuditVerifyResult:
    """Verification outcome returned by `verify_audit_ledger`."""

    valid: bool
    record_count: int
    head_hash: str | None
    hmac_verified: bool
    code: AuditVerifyFailureCode | None = None
    reason: str | None = None
    failed_at_line: int | None = None
    failed_at_seq: int | None = None

    @property
    def recordCount(self) -> int:
        return self.record_count

    @property
    def headHash(self) -> str | None:
        return self.head_hash

    @property
    def hmacVerified(self) -> bool:
        return self.hmac_verified

    @property
    def failedAtLine(self) -> int | None:
        return self.failed_at_line

    @property
    def failedAtSeq(self) -> int | None:
        return self.failed_at_seq

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "valid": self.valid,
            "recordCount": self.record_count,
            "headHash": self.head_hash,
            "hmacVerified": self.hmac_verified,
        }
        if self.code is not None:
            out["code"] = self.code
        if self.reason is not None:
            out["reason"] = self.reason
        if self.failed_at_line is not None:
            out["failedAtLine"] = self.failed_at_line
        if self.failed_at_seq is not None:
            out["failedAtSeq"] = self.failed_at_seq
        return out


def _normalize_hmac_key_bytes(
    hmac_key: str | bytes | bytearray | memoryview | None,
) -> bytes | None:
    if hmac_key is None:
        return None
    if isinstance(hmac_key, str):
        key_bytes = hmac_key.encode("utf-8")
        if not key_bytes:
            raise AuditLedgerError(
                "Audit HMAC key must not be empty.", "AUDIT_INVALID_HMAC_KEY"
            )
        return key_bytes
    if isinstance(hmac_key, (bytes, bytearray, memoryview)):
        key_bytes = bytes(hmac_key)
        if not key_bytes:
            raise AuditLedgerError(
                "Audit HMAC key must not be empty.", "AUDIT_INVALID_HMAC_KEY"
            )
        return key_bytes
    raise AuditLedgerError(
        "Audit HMAC key must be a non-empty str or bytes.", "AUDIT_INVALID_HMAC_KEY"
    )


def resolve_audit_hmac_key_from_env(
    env_var_name: str,
    env: Mapping[str, str | None] | None = None,
) -> str:
    """Resolve an HMAC signing/verification key strictly from an environment variable name."""
    if not isinstance(env_var_name, str) or not env_var_name.strip():
        raise AuditLedgerError(
            "HMAC key environment variable name must not be empty.",
            "AUDIT_INVALID_HMAC_KEY_ENV",
        )
    trimmed_name = env_var_name.strip()
    eff_env = os.environ if env is None else env
    secret = eff_env.get(trimmed_name)
    if not isinstance(secret, str) or len(secret) == 0:
        raise AuditLedgerError(
            f'Environment variable "{trimmed_name}" for audit HMAC key is unset or empty.',
            "AUDIT_MISSING_HMAC_KEY_ENV",
        )
    return secret


def _matches_default_sensitive_glob(candidate: str) -> bool:
    lower = candidate.lower()
    if (
        "." not in lower
        and "id_rsa" not in lower
        and "id_ed25519" not in lower
    ):
        return False
    posix = candidate.replace("\\", "/")
    if "/" not in posix and len(posix) > 512:
        posix = f"{posix[:128]}{posix[-128:]}"
    with_slash = posix if posix.startswith("/") else f"/{posix}"
    for compiled in _COMPILED_DEFAULT_DENY_GLOBS:
        if (
            compiled.search(posix) is not None
            or compiled.search(with_slash) is not None
        ):
            return True
    return False


def looks_like_raw_sensitive_path(value: str) -> bool:
    """Return True if `value` resembles a raw filesystem path, `file:` URI, `..` traversal, or dotfile."""
    trimmed = value.strip()
    if not trimmed:
        return False
    if (
        trimmed.startswith("/")
        or trimmed.startswith("\\")
        or trimmed == "~"
        or trimmed.startswith("~/")
        or trimmed.startswith("~\\")
        or _WIN_DRIVE_PREFIX_RE.match(trimmed) is not None
        or _EMBEDDED_POSIX_PATH_RE.search(trimmed) is not None
        or _EMBEDDED_TILDE_PATH_RE.search(trimmed) is not None
        or _EMBEDDED_WIN_DRIVE_RE.search(trimmed) is not None
        or _EMBEDDED_UNC_PATH_RE.search(trimmed) is not None
        or _EMBEDDED_FILE_SCHEME_RE.search(trimmed) is not None
    ):
        return True
    lower = trimmed.lower()
    if lower.startswith("file:") or "file://" in lower:
        return True
    if (
        trimmed == ".."
        or _DOT_DOT_SEGMENT_RE.search(trimmed) is not None
        or _ENCODED_SENSITIVE_PATH_RE.search(trimmed) is not None
    ):
        return True
    if _matches_default_sensitive_glob(trimmed):
        return True
    if len(trimmed) <= 4096:
        for tok in _TOKEN_SPLIT_RE.split(trimmed):
            if tok and _matches_default_sensitive_glob(tok):
                return True
    return False


def _clamp_and_redact_controls(raw: str) -> str:
    cleaned = _CONTROL_CHARS_RE.sub(" ", raw).strip()
    scan_slice = (
        cleaned[:_MAX_AUDIT_SCAN_WINDOW]
        if len(cleaned) > _MAX_AUDIT_SCAN_WINDOW
        else cleaned
    )
    redacted = redact_text_with_underscore_boundaries(scan_slice).text
    if (
        len(redacted) > _MAX_AUDIT_STRING_LENGTH
        or len(cleaned) > _MAX_AUDIT_SCAN_WINDOW
    ):
        return f"{redacted[: _MAX_AUDIT_STRING_LENGTH - 3]}..."
    return redacted


def sanitize_audit_rule_id(raw_rule_id: str) -> str:
    """Sanitize `ruleId` under strict zero-echo rules (never logs raw secrets or concrete paths)."""
    if not isinstance(raw_rule_id, str):
        raise AuditLedgerError(
            "Audit record ruleId must be a string.", "AUDIT_INVALID_EVENT"
        )
    no_controls = _CONTROL_CHARS_RE.sub(" ", raw_rule_id).strip()
    if not no_controls:
        return "unknown_rule"

    if no_controls.startswith("denied_glob:"):
        glob_part = no_controls[len("denied_glob:") :].strip()
        if (
            glob_part.startswith("**/")
            and _DOT_DOT_SEGMENT_RE.search(glob_part) is None
            and _ENCODED_SENSITIVE_PATH_RE.search(glob_part) is None
            and _EMBEDDED_POSIX_PATH_RE.search(glob_part) is None
            and _EMBEDDED_TILDE_PATH_RE.search(glob_part) is None
            and _EMBEDDED_WIN_DRIVE_RE.search(glob_part) is None
            and _EMBEDDED_UNC_PATH_RE.search(glob_part) is None
            and "file:" not in glob_part.lower()
        ):
            return _clamp_and_redact_controls(f"denied_glob:{glob_part}")
        if looks_like_raw_sensitive_path(glob_part):
            return "denied_glob:[REDACTED:sensitive_path]"
        return _clamp_and_redact_controls(f"denied_glob:{glob_part}")

    if no_controls.startswith("excluded_project:"):
        proj_part = no_controls[len("excluded_project:") :].strip()
        if looks_like_raw_sensitive_path(proj_part):
            return "excluded_project:[REDACTED:sensitive_path]"
        return _clamp_and_redact_controls(f"excluded_project:{proj_part}")

    if no_controls.startswith("tool_denied:"):
        pat_part = no_controls[len("tool_denied:") :].strip()
        if looks_like_raw_sensitive_path(pat_part):
            return "tool_denied:[REDACTED:sensitive_path]"
        return _clamp_and_redact_controls(f"tool_denied:{pat_part}")

    if looks_like_raw_sensitive_path(no_controls):
        return "[REDACTED:sensitive_path]"
    sanitized = _clamp_and_redact_controls(no_controls)
    if looks_like_raw_sensitive_path(sanitized):
        return "[REDACTED:sensitive_path]"
    return sanitized


def sanitize_audit_tool_name(raw_tool_name: str | None) -> str | None:
    """Sanitize `toolName` under strict zero-echo rules (never logs raw secrets or sensitive paths)."""
    if raw_tool_name is None:
        return None
    if not isinstance(raw_tool_name, str):
        raise AuditLedgerError(
            "Audit record toolName must be a string or None.", "AUDIT_INVALID_EVENT"
        )
    no_controls = _CONTROL_CHARS_RE.sub(" ", raw_tool_name).strip()
    if not no_controls:
        return None
    if looks_like_raw_sensitive_path(no_controls):
        return "[REDACTED:sensitive_path]"
    sanitized = _clamp_and_redact_controls(no_controls)
    if looks_like_raw_sensitive_path(sanitized):
        return "[REDACTED:sensitive_path]"
    return sanitized


def _normalize_policy_hash(raw_policy_hash: Any) -> str | None:
    if raw_policy_hash is None or raw_policy_hash is _UNSET:
        return None
    if not isinstance(raw_policy_hash, str):
        raise AuditLedgerError(
            "Audit policyHash must be a 64-character lowercase hex SHA-256 string or None.",
            "AUDIT_INVALID_POLICY_HASH",
        )
    normalized = raw_policy_hash.strip().lower()
    if not normalized:
        return None
    if _HEX64_LOWER_RE.match(normalized) is None:
        raise AuditLedgerError(
            "Audit policyHash must be a 64-character hex SHA-256 string.",
            "AUDIT_INVALID_POLICY_HASH",
        )
    return normalized


def encode_canonical_json_string(value: str) -> str:
    """Encode `value` as an RFC 8785 / ES2019 canonical JSON string literal matching TypeScript bit-for-bit."""
    parts: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if code == 0x22:
            parts.append('\\"')
        elif code == 0x5C:
            parts.append("\\\\")
        elif code == 0x08:
            parts.append("\\b")
        elif code == 0x09:
            parts.append("\\t")
        elif code == 0x0A:
            parts.append("\\n")
        elif code == 0x0C:
            parts.append("\\f")
        elif code == 0x0D:
            parts.append("\\r")
        elif code < 0x20 or (0xD800 <= code <= 0xDFFF):
            parts.append(f"\\u{code:04x}")
        else:
            parts.append(ch)
    parts.append('"')
    return "".join(parts)


def canonicalize_audit_record_payload(
    *,
    schema_version: int,
    seq: int,
    timestamp: str,
    rule_id: str,
    category: str,
    direction: str,
    action: str,
    tool_name: str | None,
    policy_hash: str | None,
    prev_hash: str,
) -> str:
    """Serialize the 10-field audit record payload + `prevHash` into canonical sorted-key JSON with no spaces."""
    policy_hash_json = (
        "null" if policy_hash is None else encode_canonical_json_string(policy_hash)
    )
    tool_name_json = (
        "null" if tool_name is None else encode_canonical_json_string(tool_name)
    )
    return (
        "{"
        f'"action":{encode_canonical_json_string(action)},'
        f'"category":{encode_canonical_json_string(category)},'
        f'"direction":{encode_canonical_json_string(direction)},'
        f'"policyHash":{policy_hash_json},'
        f'"prevHash":{encode_canonical_json_string(prev_hash)},'
        f'"ruleId":{encode_canonical_json_string(rule_id)},'
        f'"schemaVersion":{schema_version},'
        f'"seq":{seq},'
        f'"timestamp":{encode_canonical_json_string(timestamp)},'
        f'"toolName":{tool_name_json}'
        "}"
    )


def compute_audit_record_hash(
    *,
    schema_version: int = AUDIT_LEDGER_SCHEMA_VERSION,
    seq: int,
    timestamp: str,
    rule_id: str,
    category: str,
    direction: str,
    action: str,
    tool_name: str | None,
    policy_hash: str | None,
    prev_hash: str,
) -> str:
    """Compute lowercase 64-hex SHA-256 over `canonicalize_audit_record_payload(...)`."""
    canonical = canonicalize_audit_record_payload(
        schema_version=schema_version,
        seq=seq,
        timestamp=timestamp,
        rule_id=rule_id,
        category=category,
        direction=direction,
        action=action,
        tool_name=tool_name,
        policy_hash=policy_hash,
        prev_hash=prev_hash,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_audit_record_hmac(
    record_hash: str,
    hmac_key: str | bytes | bytearray | memoryview,
) -> str:
    """Compute lowercase 64-hex HMAC-SHA256 over `record_hash`."""
    key_bytes = _normalize_hmac_key_bytes(hmac_key)
    assert key_bytes is not None
    return hmac_mod.new(
        key_bytes, record_hash.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def verify_audit_record_hmac(
    record_hash: str,
    actual_hmac_hex: str,
    hmac_key: str | bytes | bytearray | memoryview,
) -> bool:
    """Constant-time HMAC-SHA256 verification using `hmac.compare_digest`."""
    if not isinstance(actual_hmac_hex, str) or _HEX64_LOWER_RE.match(actual_hmac_hex) is None:
        return False
    expected_hex = compute_audit_record_hmac(record_hash, hmac_key)
    return hmac_mod.compare_digest(expected_hex, actual_hmac_hex)


def serialize_audit_ledger_record(record: AuditLedgerRecord) -> str:
    """Serialize a 12-field `AuditLedgerRecord` into a deterministic single-line JSON string (without `\\n`)."""
    policy_hash_json = (
        "null"
        if record.policy_hash is None
        else encode_canonical_json_string(record.policy_hash)
    )
    tool_name_json = (
        "null"
        if record.tool_name is None
        else encode_canonical_json_string(record.tool_name)
    )
    hmac_json = (
        "null" if record.hmac is None else encode_canonical_json_string(record.hmac)
    )
    return (
        "{"
        f'"schemaVersion":{record.schema_version},'
        f'"seq":{record.seq},'
        f'"timestamp":{encode_canonical_json_string(record.timestamp)},'
        f'"ruleId":{encode_canonical_json_string(record.rule_id)},'
        f'"category":{encode_canonical_json_string(record.category)},'
        f'"direction":{encode_canonical_json_string(record.direction)},'
        f'"action":{encode_canonical_json_string(record.action)},'
        f'"toolName":{tool_name_json},'
        f'"policyHash":{policy_hash_json},'
        f'"prevHash":{encode_canonical_json_string(record.prev_hash)},'
        f'"hash":{encode_canonical_json_string(record.hash)},'
        f'"hmac":{hmac_json}'
        "}"
    )


def _sort_strings_ascii(items: Sequence[str] | None) -> list[str]:
    if not items:
        return []
    return sorted(set(items))


def _serialize_canonical_unknown(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        if val != val or val in (float("inf"), float("-inf")):
            return "null"
        return str(val)
    if isinstance(val, str):
        return encode_canonical_json_string(val)
    if isinstance(val, (list, tuple)):
        return "[" + ",".join(_serialize_canonical_unknown(v) for v in val) + "]"
    if isinstance(val, Mapping):
        keys = sorted(
            (str(k) for k, v in val.items() if not callable(v)),
        )
        entries = [
            f"{encode_canonical_json_string(k)}:{_serialize_canonical_unknown(val[k])}"
            for k in keys
        ]
        return "{" + ",".join(entries) + "}"
    return "null"


def compute_guard_policy_hash(
    options: GuardOptions | Mapping[str, Any] | None = None,
) -> str:
    """Compute a deterministic zero-secret 64-hex SHA-256 `policyHash` over `GuardOptions` matching TS."""
    opts = coerce_guard_options(options)

    def hash_list(values: Sequence[str] | None) -> list[str]:
        return [
            hashlib.sha256(v.encode("utf-8")).hexdigest()
            for v in _sort_strings_ascii(values)
        ]

    if opts.secrets is False:
        secrets_summary: Any = False
    else:
        sec_opts = (
            coerce_secret_scan_options(opts.secrets)
            if opts.secrets is not None
            else None
        )
        extra_ids: list[str] = []
        if sec_opts is not None and sec_opts.extra_rules:
            for r in sec_opts.extra_rules:
                rid = r.id if hasattr(r, "id") else (r.get("id") if isinstance(r, Mapping) else None)
                if isinstance(rid, str):
                    extra_ids.append(rid)
        secrets_summary = {
            "disableRules": _sort_strings_ascii(
                sec_opts.disable_rules if sec_opts is not None else None
            ),
            "extraRuleIds": _sort_strings_ascii(extra_ids),
            "mode": sec_opts.mode if sec_opts is not None else "redact",
        }

    if opts.paths is False:
        paths_summary: Any = {
            "enabled": False,
            "excludeProjectsHash": hash_list(opts.exclude_projects),
        }
    else:
        p_opts = (
            coerce_path_policy_options(opts.paths) if opts.paths is not None else None
        )
        combined_excl = [
            *(p_opts.exclude_projects if p_opts and p_opts.exclude_projects else ()),
            *(opts.exclude_projects or ()),
        ]
        paths_summary = {
            "allowRootsCount": (
                len(p_opts.allow_roots)
                if p_opts is not None and p_opts.allow_roots is not None
                else 0
            ),
            "allowRootsHash": hash_list(
                p_opts.allow_roots if p_opts is not None else None
            ),
            "caseSensitiveGlobs": (
                p_opts.case_sensitive_globs if p_opts is not None else False
            ),
            "denyGlobsHash": hash_list(
                p_opts.deny_globs if p_opts is not None else None
            ),
            "enabled": True,
            "excludeProjectsHash": hash_list(combined_excl),
            "useDefaultDenyGlobs": (
                p_opts.use_default_deny_globs if p_opts is not None else True
            ),
        }

    t_opts = coerce_tool_policy_options(opts.tools)
    tools_summary = {
        "allow": _sort_strings_ascii(t_opts.allow if t_opts is not None else None),
        "contractKeys": _sort_strings_ascii(
            list(t_opts.contracts.keys())
            if t_opts is not None and t_opts.contracts is not None
            else ()
        ),
        "deny": _sort_strings_ascii(t_opts.deny if t_opts is not None else None),
        "maxResponseBytes": (
            t_opts.max_response_bytes if t_opts is not None else None
        ),
        "onOversize": t_opts.on_oversize if t_opts is not None else "truncate",
    }

    egress_summary: Any = False
    if opts.egress is not None and opts.egress is not False:
        compiled = compile_outbound_policy(opts.egress)
        if compiled.ok and compiled.canonical_policy_hash is not None:
            egress_summary = {"canonicalPolicyHash": compiled.canonical_policy_hash}
        else:
            raw_ser = _serialize_canonical_unknown(
                opts.egress if isinstance(opts.egress, Mapping) else str(opts.egress)
            )
            egress_summary = {
                "rawHash": hashlib.sha256(raw_ser.encode("utf-8")).hexdigest()
            }

    if opts.untrusted is None or opts.untrusted is False:
        untrusted_summary: Any = False
    else:
        u_opts = coerce_untrusted_guard_options(opts.untrusted)
        untrusted_summary = (
            False
            if u_opts is None
            else {
                "boundaryTag": u_opts.boundary_tag,
                "enabled": u_opts.enabled,
                "mode": u_opts.mode,
                "redactSecrets": u_opts.redact_secrets,
                "stripInvisibleChars": u_opts.strip_invisible_chars,
                "trustedTools": _sort_strings_ascii(u_opts.trusted_tools),
            }
        )

    def hash_single(value: str | None) -> str | None:
        if isinstance(value, str) and value:
            return hashlib.sha256(value.encode("utf-8")).hexdigest()
        return None

    if opts.lanes is None:
        lanes_summary: Any = False
    else:
        l_opts = coerce_lane_isolation_policy_options(opts.lanes)
        lanes_summary = {
            "allowedLanes": _sort_strings_ascii(l_opts.allowed_lanes),
            "allowedRemotes": _sort_strings_ascii(l_opts.allowed_remotes),
            "allowedRootsHash": hash_list(l_opts.allowed_lane_roots),
            "deniedLanes": _sort_strings_ascii(l_opts.denied_lanes),
            "deniedRemotes": _sort_strings_ascii(l_opts.denied_remotes),
            "deniedRootsHash": hash_list(l_opts.denied_lane_roots),
            "policyFilePathHash": hash_single(l_opts.policy_file_path),
            "requireContext": (
                True if l_opts.require_context is None else l_opts.require_context
            ),
            "restrictedSinks": _sort_strings_ascii(l_opts.restricted_sinks),
            "sink": l_opts.sink,
            "stackConfigPathHash": hash_single(l_opts.stack_config_path),
            "useEnv": True if l_opts.use_env is None else bool(l_opts.use_env),
        }

    canonical = _serialize_canonical_unknown(
        {
            "egress": egress_summary,
            "lanes": lanes_summary,
            "paths": paths_summary,
            "schemaVersion": 1,
            "secrets": secrets_summary,
            "tools": tools_summary,
            "untrusted": untrusted_summary,
        }
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _extract_event_fields(
    event: ViolationEvent | Mapping[str, Any],
) -> tuple[str, str, str, str, str | None, str | None, Any]:
    if isinstance(event, ViolationEvent):
        return (
            event.rule_id,
            event.category,
            event.direction,
            event.action,
            event.timestamp,
            event.tool_name,
            _UNSET,
        )
    if isinstance(event, Mapping):
        rule_id = event.get("rule_id", event.get("ruleId"))
        category = event.get("category")
        direction = event.get("direction")
        action = event.get("action")
        timestamp = event.get("timestamp")
        tool_name = (
            event["tool_name"]
            if "tool_name" in event
            else event.get("toolName", None)
        )
        pol_hash = (
            event["policy_hash"]
            if "policy_hash" in event
            else (event["policyHash"] if "policyHash" in event else _UNSET)
        )
        return (rule_id, category, direction, action, timestamp, tool_name, pol_hash)
    raise AuditLedgerError(
        "Audit event must be a ViolationEvent or mapping.", "AUDIT_INVALID_EVENT"
    )


def build_audit_ledger_record(
    seq: int,
    prev_hash: str,
    event: ViolationEvent | Mapping[str, Any],
    *,
    policy_hash: str | None = None,
    hmac_key: str | bytes | bytearray | memoryview | None = None,
) -> AuditLedgerRecord:
    """Build a single `AuditLedgerRecord` deterministically from a `ViolationEvent` or dict."""
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        raise AuditLedgerError(
            "Audit record seq must be a positive integer.", "AUDIT_INVALID_SEQ"
        )
    if not isinstance(prev_hash, str) or _HEX64_LOWER_RE.match(prev_hash) is None:
        raise AuditLedgerError(
            "Audit record prevHash must be a 64-character lowercase hex SHA-256 string.",
            "AUDIT_INVALID_PREV_HASH",
        )

    (
        raw_rule_id,
        raw_category,
        raw_direction,
        raw_action,
        raw_ts,
        raw_tool_name,
        event_pol_hash,
    ) = _extract_event_fields(event)

    if not isinstance(raw_category, str) or raw_category not in _VALID_CATEGORIES:
        raise AuditLedgerError(
            f'Invalid audit event category "{raw_category}".', "AUDIT_INVALID_EVENT"
        )
    if not isinstance(raw_direction, str) or raw_direction not in _VALID_DIRECTIONS:
        raise AuditLedgerError(
            f'Invalid audit event direction "{raw_direction}".', "AUDIT_INVALID_EVENT"
        )
    if not isinstance(raw_action, str) or raw_action not in _VALID_ACTIONS:
        raise AuditLedgerError(
            f'Invalid audit event action "{raw_action}".', "AUDIT_INVALID_EVENT"
        )

    eff_ts = (
        datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        if raw_ts is None
        else raw_ts
    )
    if not isinstance(eff_ts, str) or not eff_ts.strip():
        raise AuditLedgerError(
            "Audit record timestamp must be a non-empty string.", "AUDIT_INVALID_EVENT"
        )
    trimmed_ts = eff_ts.strip()
    if _ISO_8601_TIMESTAMP_RE.match(trimmed_ts) is None:
        raise AuditLedgerError(
            "Audit record timestamp must be a valid ISO-8601 timestamp.",
            "AUDIT_INVALID_TIMESTAMP",
        )

    safe_timestamp = trimmed_ts
    safe_rule_id = sanitize_audit_rule_id(raw_rule_id)
    safe_tool_name = sanitize_audit_tool_name(raw_tool_name)
    eff_policy_hash = _normalize_policy_hash(
        event_pol_hash if event_pol_hash is not _UNSET else policy_hash
    )

    rec_hash = compute_audit_record_hash(
        schema_version=AUDIT_LEDGER_SCHEMA_VERSION,
        seq=seq,
        timestamp=safe_timestamp,
        rule_id=safe_rule_id,
        category=raw_category,
        direction=raw_direction,
        action=raw_action,
        tool_name=safe_tool_name,
        policy_hash=eff_policy_hash,
        prev_hash=prev_hash,
    )
    rec_hmac = (
        compute_audit_record_hmac(rec_hash, hmac_key)
        if hmac_key is not None
        else None
    )

    return AuditLedgerRecord(
        schema_version=AUDIT_LEDGER_SCHEMA_VERSION,
        seq=seq,
        timestamp=safe_timestamp,
        rule_id=safe_rule_id,
        category=raw_category,  # type: ignore[arg-type]
        direction=raw_direction,  # type: ignore[arg-type]
        action=raw_action,  # type: ignore[arg-type]
        tool_name=safe_tool_name,
        policy_hash=eff_policy_hash,
        prev_hash=prev_hash,
        hash=rec_hash,
        hmac=rec_hmac,
    )


def _coerce_verify_options(
    options: VerifyAuditLedgerOptions | Mapping[str, Any] | None,
    *,
    hmac_key: str | bytes | bytearray | memoryview | None = None,
    allow_empty: bool | None = None,
    allow_unverified_hmac: bool | None = None,
) -> VerifyAuditLedgerOptions:
    if isinstance(options, VerifyAuditLedgerOptions):
        base = options
    elif isinstance(options, Mapping):
        base = VerifyAuditLedgerOptions(
            hmac_key=options.get("hmac_key", options.get("hmacKey")),
            allow_empty=bool(
                options.get("allow_empty", options.get("allowEmpty", False))
            ),
            allow_unverified_hmac=bool(
                options.get(
                    "allow_unverified_hmac",
                    options.get("allowUnverifiedHmac", False),
                )
            ),
        )
    elif options is None:
        base = VerifyAuditLedgerOptions()
    else:
        raise TypeError(
            "verify options must be VerifyAuditLedgerOptions, mapping, or None"
        )

    return VerifyAuditLedgerOptions(
        hmac_key=hmac_key if hmac_key is not None else base.hmac_key,
        allow_empty=allow_empty if allow_empty is not None else base.allow_empty,
        allow_unverified_hmac=(
            allow_unverified_hmac
            if allow_unverified_hmac is not None
            else base.allow_unverified_hmac
        ),
    )


def verify_audit_ledger_bytes(
    raw_bytes: bytes | bytearray | memoryview,
    options: VerifyAuditLedgerOptions | Mapping[str, Any] | None = None,
    *,
    hmac_key: str | bytes | bytearray | memoryview | None = None,
    allow_empty: bool | None = None,
    allow_unverified_hmac: bool | None = None,
) -> AuditVerifyResult:
    """Verify raw bytes of an audit JSONL ledger against SHA-256 chain and optional HMAC-SHA256."""
    opts = _coerce_verify_options(
        options,
        hmac_key=hmac_key,
        allow_empty=allow_empty,
        allow_unverified_hmac=allow_unverified_hmac,
    )
    key_bytes = _normalize_hmac_key_bytes(opts.hmac_key)
    data = bytes(raw_bytes)

    if len(data) == 0:
        if opts.allow_empty:
            return AuditVerifyResult(
                valid=True,
                record_count=0,
                head_hash=None,
                hmac_verified=False,
            )
        return AuditVerifyResult(
            valid=False,
            record_count=0,
            head_hash=None,
            hmac_verified=False,
            code="EMPTY_LEDGER",
            reason="Audit ledger is empty (0 records); possible full-file truncation.",
            failed_at_line=1,
            failed_at_seq=1,
        )

    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return AuditVerifyResult(
            valid=False,
            record_count=0,
            head_hash=None,
            hmac_verified=False,
            code="CORRUPTED_ENCODING",
            reason="Audit ledger contains invalid UTF-8 byte sequence.",
            failed_at_line=1,
            failed_at_seq=1,
        )

    if "\x00" in text:
        return AuditVerifyResult(
            valid=False,
            record_count=0,
            head_hash=None,
            hmac_verified=False,
            code="CORRUPTED_ENCODING",
            reason="Audit ledger contains null byte.",
            failed_at_line=1,
            failed_at_seq=1,
        )

    has_trailing_newline = text.endswith("\n")
    all_split_lines = text[:-1].split("\n") if has_trailing_newline else text.split("\n")
    complete_line_count = (
        len(all_split_lines)
        if has_trailing_newline
        else max(0, len(all_split_lines) - 1)
    )

    expected_seq = 1
    expected_prev_hash = AUDIT_GENESIS_PREV_HASH
    saw_signed_record: bool | None = None

    for idx in range(complete_line_count):
        orig_line = all_split_lines[idx]
        line_num = idx + 1
        raw_line = orig_line[:-1] if orig_line.endswith("\r") else orig_line

        if not raw_line or not raw_line.strip():
            return AuditVerifyResult(
                valid=False,
                record_count=idx,
                head_hash=expected_prev_hash if idx > 0 else None,
                hmac_verified=False,
                code="TRUNCATED_OR_MALFORMED",
                reason=f"Empty or whitespace-only line at line {line_num}.",
                failed_at_line=line_num,
                failed_at_seq=expected_seq,
            )

        try:
            parsed = parse_json_strict(raw_line)
        except Exception as err:
            raw_msg = str(err)
            if raw_msg.startswith("Duplicate JSON key"):
                safe_reason = (
                    f"Malformed JSON record at line {line_num}: duplicate object key."
                )
            elif raw_msg.startswith("Forbidden JSON key"):
                safe_reason = (
                    f"Malformed JSON record at line {line_num}: forbidden object key."
                )
            else:
                safe_reason = f"Malformed or truncated JSON record at line {line_num}."
            return AuditVerifyResult(
                valid=False,
                record_count=idx,
                head_hash=expected_prev_hash if idx > 0 else None,
                hmac_verified=False,
                code="TRUNCATED_OR_MALFORMED",
                reason=safe_reason,
                failed_at_line=line_num,
                failed_at_seq=expected_seq,
            )

        if not isinstance(parsed, dict):
            return AuditVerifyResult(
                valid=False,
                record_count=idx,
                head_hash=expected_prev_hash if idx > 0 else None,
                hmac_verified=False,
                code="SCHEMA_INVALID",
                reason=f"Audit record at line {line_num} must be a JSON object.",
                failed_at_line=line_num,
                failed_at_seq=expected_seq,
            )

        if set(parsed.keys()) != _EXPECTED_RECORD_KEYS:
            return AuditVerifyResult(
                valid=False,
                record_count=idx,
                head_hash=expected_prev_hash if idx > 0 else None,
                hmac_verified=False,
                code="SCHEMA_INVALID",
                reason=f"Audit record at line {line_num} has missing or unrecognized schema fields.",
                failed_at_line=line_num,
                failed_at_seq=expected_seq,
            )

        schema_ver = parsed["schemaVersion"]
        if (
            isinstance(schema_ver, bool)
            or not isinstance(schema_ver, int)
            or schema_ver != AUDIT_LEDGER_SCHEMA_VERSION
        ):
            return AuditVerifyResult(
                valid=False,
                record_count=idx,
                head_hash=expected_prev_hash if idx > 0 else None,
                hmac_verified=False,
                code="SCHEMA_INVALID",
                reason=f"Unsupported schemaVersion at line {line_num} (expected {AUDIT_LEDGER_SCHEMA_VERSION}).",
                failed_at_line=line_num,
                failed_at_seq=expected_seq,
            )

        seq = parsed["seq"]
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
            return AuditVerifyResult(
                valid=False,
                record_count=idx,
                head_hash=expected_prev_hash if idx > 0 else None,
                hmac_verified=False,
                code="SCHEMA_INVALID",
                reason=f"Invalid seq field at line {line_num} (expected positive integer).",
                failed_at_line=line_num,
                failed_at_seq=expected_seq,
            )

        if seq != expected_seq:
            return AuditVerifyResult(
                valid=False,
                record_count=idx,
                head_hash=expected_prev_hash if idx > 0 else None,
                hmac_verified=False,
                code="SEQ_MISMATCH",
                reason=f"Sequence number mismatch at line {line_num} (expected {expected_seq}, got {seq}).",
                failed_at_line=line_num,
                failed_at_seq=expected_seq,
            )

        timestamp = parsed["timestamp"]
        rule_id = parsed["ruleId"]
        category = parsed["category"]
        direction = parsed["direction"]
        action = parsed["action"]
        tool_name = parsed["toolName"]
        policy_hash = parsed["policyHash"]
        prev_hash = parsed["prevHash"]
        rec_hash = parsed["hash"]
        rec_hmac = parsed["hmac"]

        if (
            not isinstance(timestamp, str)
            or _ISO_8601_TIMESTAMP_RE.match(timestamp) is None
            or not isinstance(rule_id, str)
            or not rule_id
            or not isinstance(category, str)
            or category not in _VALID_CATEGORIES
            or not isinstance(direction, str)
            or direction not in _VALID_DIRECTIONS
            or not isinstance(action, str)
            or action not in _VALID_ACTIONS
            or (
                tool_name is not None
                and (not isinstance(tool_name, str) or not tool_name)
            )
            or (
                policy_hash is not None
                and (
                    not isinstance(policy_hash, str)
                    or _HEX64_LOWER_RE.match(policy_hash) is None
                )
            )
            or not isinstance(prev_hash, str)
            or _HEX64_LOWER_RE.match(prev_hash) is None
            or not isinstance(rec_hash, str)
            or _HEX64_LOWER_RE.match(rec_hash) is None
            or (
                rec_hmac is not None
                and (
                    not isinstance(rec_hmac, str)
                    or _HEX64_LOWER_RE.match(rec_hmac) is None
                )
            )
        ):
            return AuditVerifyResult(
                valid=False,
                record_count=idx,
                head_hash=expected_prev_hash if idx > 0 else None,
                hmac_verified=False,
                code="SCHEMA_INVALID",
                reason=f"Invalid field value types or hex format at line {line_num}.",
                failed_at_line=line_num,
                failed_at_seq=expected_seq,
            )

        if prev_hash != expected_prev_hash:
            return AuditVerifyResult(
                valid=False,
                record_count=idx,
                head_hash=expected_prev_hash if idx > 0 else None,
                hmac_verified=False,
                code="PREV_HASH_MISMATCH",
                reason=f"Broken hash chain prevHash at line {line_num} (seq {seq}).",
                failed_at_line=line_num,
                failed_at_seq=seq,
            )

        recomputed_hash = compute_audit_record_hash(
            schema_version=AUDIT_LEDGER_SCHEMA_VERSION,
            seq=seq,
            timestamp=timestamp,
            rule_id=rule_id,
            category=category,
            direction=direction,
            action=action,
            tool_name=tool_name,
            policy_hash=policy_hash,
            prev_hash=prev_hash,
        )
        if rec_hash != recomputed_hash:
            return AuditVerifyResult(
                valid=False,
                record_count=idx,
                head_hash=expected_prev_hash if idx > 0 else None,
                hmac_verified=False,
                code="HASH_MISMATCH",
                reason=f"Record SHA-256 hash mismatch at line {line_num} (seq {seq}).",
                failed_at_line=line_num,
                failed_at_seq=seq,
            )

        is_record_signed = rec_hmac is not None
        if saw_signed_record is None:
            saw_signed_record = is_record_signed
        elif saw_signed_record != is_record_signed:
            return AuditVerifyResult(
                valid=False,
                record_count=idx,
                head_hash=expected_prev_hash if idx > 0 else None,
                hmac_verified=False,
                code="HMAC_INVALID",
                reason=f"Inconsistent HMAC presence across ledger records at line {line_num} (seq {seq}).",
                failed_at_line=line_num,
                failed_at_seq=seq,
            )

        if key_bytes is not None:
            if rec_hmac is None:
                return AuditVerifyResult(
                    valid=False,
                    record_count=idx,
                    head_hash=expected_prev_hash if idx > 0 else None,
                    hmac_verified=False,
                    code="HMAC_INVALID",
                    reason=f"Missing HMAC signature at line {line_num} (seq {seq}) when verification key was provided.",
                    failed_at_line=line_num,
                    failed_at_seq=seq,
                )
            if not verify_audit_record_hmac(rec_hash, rec_hmac, key_bytes):
                return AuditVerifyResult(
                    valid=False,
                    record_count=idx,
                    head_hash=expected_prev_hash if idx > 0 else None,
                    hmac_verified=False,
                    code="HMAC_INVALID",
                    reason=f"HMAC-SHA256 verification failed at line {line_num} (seq {seq}).",
                    failed_at_line=line_num,
                    failed_at_seq=seq,
                )
        elif rec_hmac is not None and not opts.allow_unverified_hmac:
            return AuditVerifyResult(
                valid=False,
                record_count=idx,
                head_hash=expected_prev_hash if idx > 0 else None,
                hmac_verified=False,
                code="HMAC_INVALID",
                reason=f"Ledger record at line {line_num} (seq {seq}) is HMAC-signed, but no HMAC verification key was provided.",
                failed_at_line=line_num,
                failed_at_seq=seq,
            )

        expected_seq = seq + 1
        expected_prev_hash = rec_hash

    if not has_trailing_newline:
        trunc_line = complete_line_count + 1
        return AuditVerifyResult(
            valid=False,
            record_count=complete_line_count,
            head_hash=expected_prev_hash if complete_line_count > 0 else None,
            hmac_verified=False,
            code="TRUNCATED_OR_MALFORMED",
            reason=f"Audit ledger is truncated (missing trailing newline at line {trunc_line}).",
            failed_at_line=trunc_line,
            failed_at_seq=expected_seq,
        )

    return AuditVerifyResult(
        valid=True,
        record_count=complete_line_count,
        head_hash=expected_prev_hash,
        hmac_verified=(key_bytes is not None and complete_line_count > 0),
    )


def verify_audit_ledger_text(
    content: str,
    options: VerifyAuditLedgerOptions | Mapping[str, Any] | None = None,
    *,
    hmac_key: str | bytes | bytearray | memoryview | None = None,
    allow_empty: bool | None = None,
    allow_unverified_hmac: bool | None = None,
) -> AuditVerifyResult:
    """Verify UTF-8 string content of an audit JSONL ledger."""
    return verify_audit_ledger_bytes(
        content.encode("utf-8", errors="surrogatepass"),
        options,
        hmac_key=hmac_key,
        allow_empty=allow_empty,
        allow_unverified_hmac=allow_unverified_hmac,
    )


def verify_audit_ledger(
    file_path: str | os.PathLike[str],
    options: VerifyAuditLedgerOptions | Mapping[str, Any] | None = None,
    *,
    hmac_key: str | bytes | bytearray | memoryview | None = None,
    allow_empty: bool | None = None,
    allow_unverified_hmac: bool | None = None,
) -> AuditVerifyResult:
    """Read `<file_path>` from disk and verify the SHA-256 hash chain and optional HMAC-SHA256.

    Raises `AuditLedgerError` or `OSError` on IO/usage errors (exit code 2 in CLI);
    returns `AuditVerifyResult(valid=False, ...)` on tampering, truncation, or bad HMAC (exit code 1).
    """
    path_str = os.fspath(file_path)
    if not isinstance(path_str, str) or not path_str.strip() or "\x00" in path_str:
        raise AuditLedgerError("Invalid audit ledger file path.", "AUDIT_INVALID_PATH")

    opts = _coerce_verify_options(
        options,
        hmac_key=hmac_key,
        allow_empty=allow_empty,
        allow_unverified_hmac=allow_unverified_hmac,
    )
    if opts.hmac_key is not None:
        _normalize_hmac_key_bytes(opts.hmac_key)

    no_follow = getattr(os, "O_NOFOLLOW", 0)
    binary_flag = getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path_str, os.O_RDONLY | no_follow | binary_flag)
    except OSError as err:
        if err.errno in (
            errno.ELOOP,
            getattr(errno, "EMLINK", -1),
            getattr(errno, "EFTYPE", -1),
        ):
            try:
                if stat.S_ISLNK(os.lstat(path_str).st_mode):
                    raise AuditLedgerError(
                        f'Refusing to open symbolic link "{path_str}" as audit ledger.',
                        "AUDIT_SYMLINK_REJECTED",
                    ) from err
            except AuditLedgerError:
                raise
            except OSError:
                pass
        raise

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AuditLedgerError(
                f'Audit ledger path "{path_str}" is not a regular file.',
                "AUDIT_NOT_REGULAR_FILE",
            )
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
    finally:
        os.close(fd)

    return verify_audit_ledger_bytes(raw_bytes, opts)


def _read_all_fd(fd: int, size: int) -> bytes:
    os.lseek(fd, 0, os.SEEK_SET)
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = os.read(fd, min(65536, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    offset = 0
    total = len(data)
    while offset < total:
        written = os.write(fd, view[offset:])
        if written <= 0:
            raise AuditLedgerError(
                "Short write while appending audit ledger record.", "AUDIT_IO_ERROR"
            )
        offset += written


def _is_process_alive(pid: int) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError as err:
        if err.errno == errno.EPERM:
            return True
        return False


def _try_break_stale_audit_lock(
    lock_path: str, expected_ino: int, expected_mtime_ns: int
) -> None:
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    break_path = f"{lock_path}.break"
    try:
        existing_break = os.lstat(break_path)
        if (time.time() - existing_break.st_mtime) > _AUDIT_LOCK_STALE_SEC:
            try:
                os.unlink(break_path)
            except OSError:
                pass
    except OSError:
        pass

    try:
        break_fd = os.open(
            break_path,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | no_follow,
            0o600,
        )
    except OSError:
        return

    try:
        cur_st = os.lstat(lock_path)
        if (
            not stat.S_ISLNK(cur_st.st_mode)
            and cur_st.st_ino == expected_ino
            and cur_st.st_mtime_ns == expected_mtime_ns
        ):
            os.unlink(lock_path)
    except OSError:
        pass
    finally:
        try:
            os.close(break_fd)
        except OSError:
            pass
        try:
            os.unlink(break_path)
        except OSError:
            pass


def _try_inspect_and_break_stale_lock(lock_path: str) -> None:
    try:
        st = os.lstat(lock_path)
    except OSError:
        return

    if stat.S_ISLNK(st.st_mode):
        raise AuditLedgerError(
            f'Refusing to use symbolic link audit lockfile "{lock_path}".',
            "AUDIT_SYMLINK_REJECTED",
        )

    age_sec = time.time() - st.st_mtime
    if age_sec <= _AUDIT_LOCK_GRACE_SEC:
        return

    is_stale = age_sec >= _AUDIT_LOCK_STALE_SEC
    if not is_stale and stat.S_ISREG(st.st_mode) and 0 < st.st_size <= 4096:
        no_follow = getattr(os, "O_NOFOLLOW", 0)
        rfd: int | None = None
        try:
            rfd = os.open(lock_path, os.O_RDONLY | no_follow)
            raw_meta = os.read(rfd, st.st_size).decode("utf-8", errors="replace").strip()
            if raw_meta:
                parsed = json.loads(raw_meta)
                if isinstance(parsed, dict):
                    pid = parsed.get("pid")
                    if (
                        isinstance(pid, int)
                        and not isinstance(pid, bool)
                        and pid > 0
                        and not _is_process_alive(pid)
                    ):
                        is_stale = True
        except Exception:
            pass
        finally:
            if rfd is not None:
                try:
                    os.close(rfd)
                except OSError:
                    pass

    if is_stale:
        _try_break_stale_audit_lock(lock_path, st.st_ino, st.st_mtime_ns)


@contextmanager
def _audit_file_lock(file_path: str) -> Iterator[None]:
    """Cross-runtime atomic sidecar lockfile (`${file_path}.lock`) shared with TypeScript `AuditLedgerSink`."""
    lock_path = f"{file_path}.lock"
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    binary_flag = getattr(os, "O_BINARY", 0)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | no_follow | binary_flag
    deadline = time.monotonic() + _AUDIT_LOCK_TIMEOUT_SEC
    attempt = 0
    lock_fd: int | None = None
    pid = os.getpid()

    while True:
        try:
            lock_fd = os.open(lock_path, flags, 0o600)
            break
        except FileExistsError:
            _try_inspect_and_break_stale_lock(lock_path)
            if time.monotonic() >= deadline:
                raise AuditLedgerError(
                    f'Timed out waiting for exclusive audit ledger lock "{lock_path}".',
                    "AUDIT_LOCK_TIMEOUT",
                )
            attempt += 1
            base_ms = min(10, 1 + (attempt // 2))
            jitter_ms = (pid % 3) if attempt > 2 else 0
            time.sleep((base_ms + jitter_ms) / 1000.0)
        except OSError as err:
            if err.errno in (
                errno.ELOOP,
                getattr(errno, "EMLINK", -1),
                getattr(errno, "EFTYPE", -1),
            ):
                try:
                    if stat.S_ISLNK(os.lstat(lock_path).st_mode):
                        raise AuditLedgerError(
                            f'Refusing to use symbolic link audit lockfile "{lock_path}".',
                            "AUDIT_SYMLINK_REJECTED",
                        ) from err
                except AuditLedgerError:
                    raise
                except OSError:
                    pass
            raise

    try:
        meta_bytes = (
            json.dumps({"pid": pid, "ts": int(time.time() * 1000)}) + "\n"
        ).encode("utf-8")
        try:
            _write_all_fd(lock_fd, meta_bytes)
        finally:
            os.close(lock_fd)
            lock_fd = None
        yield
    finally:
        if lock_fd is not None:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        try:
            os.unlink(lock_path)
        except OSError:
            pass


def _lock_fd(fd: int) -> None:
    if _fcntl is not None:
        _fcntl.flock(fd, _fcntl.LOCK_EX)


def _unlock_fd(fd: int) -> None:
    if _fcntl is not None:
        try:
            _fcntl.flock(fd, _fcntl.LOCK_UN)
        except OSError:
            pass


class AuditLedgerSink:
    """Append-only, tamper-evident, zero-echo JSONL audit ledger sink (`0600` permissions + `flock`)."""

    def __init__(
        self,
        options: AuditLedgerOptions | Mapping[str, Any] | str | os.PathLike[str],
        *,
        hmac_key: str | bytes | bytearray | memoryview | None = None,
        policy_hash: str | None = _UNSET,
        policy: GuardOptions | Mapping[str, Any] | None = None,
        fsync: bool | None = None,
    ) -> None:
        if isinstance(options, (str, os.PathLike)):
            eff_path = os.fspath(options)
            eff_hmac = hmac_key
            eff_pol_hash = policy_hash
            eff_policy = policy
            eff_fsync = bool(fsync) if fsync is not None else False
        elif isinstance(options, AuditLedgerOptions):
            eff_path = options.file_path
            eff_hmac = hmac_key if hmac_key is not None else options.hmac_key
            eff_pol_hash = (
                policy_hash if policy_hash is not _UNSET else options.policy_hash
            )
            eff_policy = policy if policy is not None else options.policy
            eff_fsync = fsync if fsync is not None else options.fsync
        elif isinstance(options, Mapping):
            raw_fp = options.get("file_path", options.get("filePath"))
            eff_path = os.fspath(raw_fp) if isinstance(raw_fp, (str, os.PathLike)) else ""
            eff_hmac = (
                hmac_key
                if hmac_key is not None
                else options.get("hmac_key", options.get("hmacKey"))
            )
            if policy_hash is not _UNSET:
                eff_pol_hash = policy_hash
            elif "policy_hash" in options:
                eff_pol_hash = options["policy_hash"]
            elif "policyHash" in options:
                eff_pol_hash = options["policyHash"]
            else:
                eff_pol_hash = _UNSET
            eff_policy = (
                policy if policy is not None else options.get("policy", None)
            )
            eff_fsync = (
                fsync if fsync is not None else bool(options.get("fsync", False))
            )
        else:
            raise AuditLedgerError(
                "AuditLedgerSink requires a file path, AuditLedgerOptions, or mapping.",
                "AUDIT_INVALID_PATH",
            )

        if not isinstance(eff_path, str) or not eff_path.strip() or "\x00" in eff_path:
            raise AuditLedgerError(
                "AuditLedgerSink requires a valid non-empty file_path.",
                "AUDIT_INVALID_PATH",
            )

        self.file_path: str = eff_path
        self._hmac_key_bytes: bytes | None = _normalize_hmac_key_bytes(eff_hmac)
        self._fsync_enabled: bool = bool(eff_fsync)

        if eff_pol_hash is not _UNSET:
            self.policy_hash: str | None = _normalize_policy_hash(eff_pol_hash)
        elif eff_policy is not None:
            self.policy_hash = compute_guard_policy_hash(eff_policy)
        else:
            self.policy_hash = None

        self._lock = threading.Lock()
        self._fd: int | None = None
        self._seq: int = 0
        self._last_hash: str = AUDIT_GENESIS_PREV_HASH
        self._synced_size: int = 0
        self._closed: bool = False

        self._open_and_initialize()

    @property
    def filePath(self) -> str:
        return self.file_path

    @property
    def policyHash(self) -> str | None:
        return self.policy_hash

    @property
    def current_seq(self) -> int:
        return self._seq

    @property
    def currentSeq(self) -> int:
        return self._seq

    @property
    def head_hash(self) -> str | None:
        return None if self._seq == 0 else self._last_hash

    @property
    def headHash(self) -> str | None:
        return self.head_hash

    def _open_and_initialize(self) -> None:
        with _audit_file_lock(self.file_path):
            try:
                existing_st = os.lstat(self.file_path)
                if stat.S_ISLNK(existing_st.st_mode):
                    raise AuditLedgerError(
                        f'Refusing to open symbolic link "{self.file_path}" as audit ledger.',
                        "AUDIT_SYMLINK_REJECTED",
                    )
                if not stat.S_ISREG(existing_st.st_mode):
                    raise AuditLedgerError(
                        f'Audit ledger path "{self.file_path}" is not a regular file.',
                        "AUDIT_NOT_REGULAR_FILE",
                    )
            except FileNotFoundError:
                pass

            no_follow = getattr(os, "O_NOFOLLOW", 0)
            binary_flag = getattr(os, "O_BINARY", 0)
            flags = os.O_CREAT | os.O_APPEND | os.O_RDWR | no_follow | binary_flag

            fd = os.open(self.file_path, flags, 0o600)
            locked = False
            try:
                _lock_fd(fd)
                locked = True
                opened_st = os.fstat(fd)
                if not stat.S_ISREG(opened_st.st_mode):
                    raise AuditLedgerError(
                        f'Audit ledger "{self.file_path}" is not a regular file.',
                        "AUDIT_NOT_REGULAR_FILE",
                    )
                if hasattr(os, "fchmod"):
                    try:
                        os.fchmod(fd, 0o600)
                    except OSError:
                        pass

                if opened_st.st_size > 0:
                    existing_bytes = _read_all_fd(fd, opened_st.st_size)
                    verify_res = verify_audit_ledger_bytes(
                        existing_bytes, hmac_key=self._hmac_key_bytes
                    )
                    if not verify_res.valid:
                        raise AuditLedgerError(
                            f'Existing audit ledger "{self.file_path}" failed integrity check ({verify_res.code}): {verify_res.reason}',
                            "AUDIT_EXISTING_LEDGER_TAMPERED",
                        )
                    self._seq = verify_res.record_count
                    self._last_hash = verify_res.head_hash or AUDIT_GENESIS_PREV_HASH
                    self._synced_size = len(existing_bytes)

                self._fd = fd
            except Exception:
                if locked:
                    _unlock_fd(fd)
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            else:
                _unlock_fd(fd)

    def _sync_external_growth_locked(self, fd: int) -> None:
        st = os.fstat(fd)
        if st.st_size < self._synced_size:
            raise AuditLedgerError(
                "Audit ledger was externally truncated while open.",
                "AUDIT_EXTERNAL_TRUNCATION",
            )
        if st.st_size == self._synced_size:
            return
        full_bytes = _read_all_fd(fd, st.st_size)
        verify_res = verify_audit_ledger_bytes(
            full_bytes, hmac_key=self._hmac_key_bytes
        )
        if not verify_res.valid:
            raise AuditLedgerError(
                f"Audit ledger failed integrity check after external write ({verify_res.code}): {verify_res.reason}",
                "AUDIT_EXISTING_LEDGER_TAMPERED",
            )
        self._seq = verify_res.record_count
        self._last_hash = verify_res.head_hash or AUDIT_GENESIS_PREV_HASH
        self._synced_size = len(full_bytes)

    def append(
        self, event: ViolationEvent | Mapping[str, Any]
    ) -> AuditLedgerRecord:
        """Append a zero-echo `ViolationEvent` or dict to the JSONL ledger and return the record."""
        with self._lock:
            if self._closed or self._fd is None:
                raise AuditLedgerError(
                    "AuditLedgerSink is closed.", "AUDIT_SINK_CLOSED"
                )
            fd = self._fd
            with _audit_file_lock(self.file_path):
                _lock_fd(fd)
                try:
                    self._sync_external_growth_locked(fd)
                    next_seq = self._seq + 1
                    record = build_audit_ledger_record(
                        next_seq,
                        self._last_hash,
                        event,
                        policy_hash=self.policy_hash,
                        hmac_key=self._hmac_key_bytes,
                    )
                    line_bytes = (serialize_audit_ledger_record(record) + "\n").encode(
                        "utf-8"
                    )
                    _write_all_fd(fd, line_bytes)
                    if self._fsync_enabled:
                        os.fsync(fd)

                    self._seq = next_seq
                    self._last_hash = record.hash
                    self._synced_size += len(line_bytes)
                    return record
                finally:
                    _unlock_fd(fd)

    record_violation = append
    recordViolation = append

    def __call__(self, event: ViolationEvent) -> None:
        self.append(event)

    def as_violation_handler(self) -> Callable[[ViolationEvent], None]:
        """Return a `Callable[[ViolationEvent], None]` suitable for `GuardOptions.on_violation`."""
        return self.__call__

    asViolationHandler = as_violation_handler

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            fd = self._fd
            self._fd = None
            if fd is not None:
                os.close(fd)

    def __enter__(self) -> AuditLedgerSink:
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()


def create_audit_ledger_sink(
    options: AuditLedgerOptions | Mapping[str, Any] | str | os.PathLike[str],
    *,
    hmac_key: str | bytes | bytearray | memoryview | None = None,
    policy_hash: str | None = _UNSET,
    policy: GuardOptions | Mapping[str, Any] | None = None,
    fsync: bool | None = None,
) -> AuditLedgerSink:
    """Create an `AuditLedgerSink`."""
    return AuditLedgerSink(
        options,
        hmac_key=hmac_key,
        policy_hash=policy_hash,
        policy=policy,
        fsync=fsync,
    )
