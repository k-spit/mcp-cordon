"""Pre-execution executable capability contracts / tool-call policy gate.

Deny-by-default gate composing existing mcp-cordon primitives:
- tool glob matching & ``allowedArgKeys`` enforcement (``policy.py``)
- outbound URL / SSRF / private-IP / metadata validation (``egress.py``)
- path confinement & credential/sensitive-file checks (``paths.py``)
- secret/credential exfiltration detection (``secrets.py``)
- download content/magic-byte inspection (``downloads.py``)
- ``untrusted_origin`` taint verification & nested taint scanning (``taint.py``)
- zero-echo audit event formatting (``audit.py``)

Strictly zero runtime dependencies and zero network I/O.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal, Mapping, Sequence

from .audit import sanitize_audit_rule_id, sanitize_audit_tool_name
from .recovery import resolve_recovery_hint
from .downloads import DownloadPolicyOptions, inspect_download
from .egress import is_url_like_key
from .egress import check_outbound_url
from .paths import check_path
from .policy import (
    MCP_CORDON_BLOCKED_CODE,
    ViolationCategory,
    check_allowed_arg_keys,
    tool_glob_to_regex,
)
from .secrets import scan_text
from .taint import scan_nested_taint, verify_taint_metadata

ToolActionClass = Literal[
    "read", "write", "exec", "outbound", "secret", "privileged", "other"
]

CapabilityDenyCode = Literal[
    "CAP_CONTRACT_INVALID",
    "CAP_INVOCATION_INVALID",
    "CAP_PROTOTYPE_POLLUTION_DENIED",
    "CAP_DEPTH_LIMIT_EXCEEDED",
    "CAP_TOOL_DENIED",
    "CAP_TOOL_NOT_ALLOWED",
    "CAP_ARG_KEY_NOT_ALLOWED",
    "CAP_ACTION_NOT_ALLOWED",
    "CAP_SECRET_PATH_DENIED",
    "CAP_SECRET_EXFIL_DENIED",
    "CAP_PATH_NOT_ALLOWED",
    "CAP_PATH_OUTSIDE_ROOTS",
    "CAP_EGRESS_HOST_NOT_ALLOWED",
    "CAP_EGRESS_PROTOCOL_NOT_ALLOWED",
    "CAP_EGRESS_SSRF_BLOCKED",
    "CAP_EGRESS_URL_INVALID",
    "CAP_DOWNLOAD_DENIED",
    "CAP_TAINT_INVALID",
    "CAP_TAINTED_OUTBOUND_DENIED",
    "CAP_TAINTED_PRIVILEGED_DENIED",
]

DEFAULT_CAPABILITY_MAX_DEPTH = 64
MAX_CAPABILITY_MAX_DEPTH = 128
DEFAULT_CAPABILITY_MAX_NODES = 10_000
MAX_CAPABILITY_MAX_NODES = 100_000
DEFAULT_CAPABILITY_MAX_ARGS_BYTES = 1_048_576
_UNSET: Any = object()

EXTRA_CREDENTIAL_DENY_GLOBS: tuple[str, ...] = (
    "**/age.key",
    "**/.age/**",
    "**/vault.key",
    "**/vault*.key",
    "**/.vault-token",
    "**/.vault/**",
    "**/credentials",
    "**/credentials.json",
    "**/credentials.yaml",
    "**/credentials.yml",
    "**/secrets.json",
    "**/secrets.yaml",
    "**/secrets.yml",
    "**/.netrc",
    "**/.npmrc",
    "**/.pypirc",
    "**/.kube/config",
    "**/.docker/config.json",
    "/etc/shadow",
    "/etc/passwd",
    "/etc/sudoers",
    "**/id_dsa*",
    "**/id_ecdsa*",
    "**/.env.local",
    "**/.env.production",
    "**/.env.secret",
)

_DANGEROUS_KEYS = frozenset({"__proto__", "constructor", "prototype"})

_VALID_ACTION_CLASSES = frozenset(
    {"read", "write", "exec", "outbound", "secret", "privileged", "other"}
)

_PRIVILEGED_ACTION_CLASSES = frozenset({"exec", "write", "privileged", "secret"})

_ISO_8601_TIMESTAMP_RE = re.compile(
    r"^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])"
    r"T(?:[01]\d|2[0-3]):[0-5]\d:(?:[0-5]\d|60)(?:\.\d{1,9})?"
    r"(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$"
)

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

_PATH_LIKE_KEYS = frozenset(
    {
        "path",
        "paths",
        "file",
        "files",
        "filepath",
        "file_path",
        "filename",
        "file_name",
        "dir",
        "dirs",
        "directory",
        "folder",
        "root",
        "roots",
        "cwd",
        "workdir",
        "working_dir",
        "workingdir",
        "working_directory",
        "location",
        "target",
        "source",
        "src",
        "dest",
        "destination",
        "input",
        "inputpath",
        "input_path",
        "output",
        "outputpath",
        "output_path",
    }
)

_PATH_KEY_SUFFIX_RE = re.compile(
    r"(?:path|paths|file|files|dir|dirs|directory|folder|root|roots|cwd|location)$",
    re.IGNORECASE,
)

_ACTION_KEYWORDS_PRIVILEGED = frozenset(
    {
        "sudo",
        "admin",
        "iam",
        "role",
        "policy",
        "deploy",
        "publish",
        "grant",
        "revoke",
        "privileged",
        "install",
    }
)

_ACTION_KEYWORDS_SECRET = frozenset(
    {
        "secret",
        "secrets",
        "credential",
        "credentials",
        "vault",
        "keychain",
        "password",
        "token",
        "apikey",
        "sshkey",
    }
)

_ACTION_KEYWORDS_EXEC = frozenset(
    {
        "exec",
        "shell",
        "bash",
        "sh",
        "zsh",
        "cmd",
        "command",
        "run",
        "spawn",
        "eval",
        "subprocess",
        "system",
        "powershell",
        "terminal",
        "script",
        "execute",
    }
)

_ACTION_KEYWORDS_OUTBOUND = frozenset(
    {
        "http",
        "https",
        "fetch",
        "curl",
        "wget",
        "request",
        "webhook",
        "email",
        "mail",
        "send",
        "upload",
        "download",
        "browse",
        "scrape",
        "navigate",
        "post",
        "proxy",
        "api",
    }
)

_ACTION_KEYWORDS_WRITE = frozenset(
    {
        "write",
        "edit",
        "patch",
        "create",
        "delete",
        "remove",
        "rm",
        "unlink",
        "mkdir",
        "mv",
        "move",
        "rename",
        "cp",
        "copy",
        "append",
        "overwrite",
        "put",
        "update",
        "save",
        "chmod",
        "chown",
        "modify",
        "set",
        "drop",
        "truncate",
    }
)

_ACTION_KEYWORDS_READ = frozenset(
    {
        "read",
        "get",
        "list",
        "search",
        "find",
        "stat",
        "inspect",
        "view",
        "cat",
        "head",
        "tail",
        "grep",
        "show",
        "lookup",
        "query",
        "load",
        "open",
        "describe",
        "info",
        "status",
    }
)

_METADATA_HOST_LITERALS = (
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data.ec2.internal",
    "fd00:ec2::254",
)

_SENSITIVE_EXACT_TOKENS = frozenset(
    {
        ".env",
        ".env.local",
        ".env.production",
        ".env.staging",
        ".env.development",
        ".env.secret",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".vault-token",
        "age.key",
        "vault.key",
        "id_rsa",
        "id_ed25519",
        "id_dsa",
        "id_ecdsa",
        "credentials.json",
        "credentials.yaml",
        "credentials.yml",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
    }
)

_SENSITIVE_PATH_SUBSTRINGS = (
    ".ssh/",
    ".aws/",
    ".gnupg/",
    ".age/",
    ".vault/",
    ".kube/config",
    ".docker/config.json",
    ".git/config",
    "/etc/shadow",
    "/etc/passwd",
    "/etc/sudoers",
    "id_rsa",
    "id_ed25519",
    "id_dsa",
    "id_ecdsa",
    "age.key",
    "vault.key",
    ".vault-token",
)

_FILENAME_KEY_PEM_RE = re.compile(r"^[a-z0-9_.-]+\.(?:pem|key)$")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")

_PRIORITY_ORDER: dict[str, int] = {
    "CAP_CONTRACT_INVALID": 1,
    "CAP_INVOCATION_INVALID": 2,
    "CAP_PROTOTYPE_POLLUTION_DENIED": 3,
    "CAP_DEPTH_LIMIT_EXCEEDED": 4,
    "CAP_TOOL_DENIED": 5,
    "CAP_TOOL_NOT_ALLOWED": 6,
    "CAP_ACTION_NOT_ALLOWED": 7,
    "CAP_ARG_KEY_NOT_ALLOWED": 8,
    "CAP_TAINT_INVALID": 9,
    "CAP_TAINTED_OUTBOUND_DENIED": 10,
    "CAP_TAINTED_PRIVILEGED_DENIED": 11,
    "CAP_SECRET_PATH_DENIED": 12,
    "CAP_SECRET_EXFIL_DENIED": 13,
    "CAP_EGRESS_SSRF_BLOCKED": 14,
    "CAP_EGRESS_PROTOCOL_NOT_ALLOWED": 15,
    "CAP_EGRESS_URL_INVALID": 16,
    "CAP_EGRESS_HOST_NOT_ALLOWED": 17,
    "CAP_PATH_OUTSIDE_ROOTS": 18,
    "CAP_PATH_NOT_ALLOWED": 19,
    "CAP_DOWNLOAD_DENIED": 20,
}


@dataclass(frozen=True)
class CapabilityContract:
    """Deny-by-default executable capability contract for tool invocations."""

    id: str | None = None
    allowed_tools: tuple[str, ...] | None = None
    denied_tools: tuple[str, ...] | None = None
    allowed_action_classes: tuple[ToolActionClass, ...] | None = None
    allowed_outbound_hosts: tuple[str, ...] | None = None
    allowed_outbound_protocols: tuple[str, ...] | None = None
    allowed_outbound_ports: tuple[int, ...] | None = None
    blocked_hosts: tuple[str, ...] | None = None
    blocked_cidrs: tuple[str, ...] | None = None
    allow_private_networks: bool = False
    allowed_read_paths: tuple[str, ...] | None = None
    allowed_write_paths: tuple[str, ...] | None = None
    allow_secret_access: bool = False
    allow_tainted_outbound: bool = False
    allow_tainted_privileged: bool = False
    allow_downloads: bool = False
    download_policy: DownloadPolicyOptions | Mapping[str, Any] | None = None
    allowed_arg_keys_by_tool: Mapping[str, Sequence[str]] | None = None
    base_dir: str | None = None
    max_depth: int = DEFAULT_CAPABILITY_MAX_DEPTH
    max_nodes: int = DEFAULT_CAPABILITY_MAX_NODES
    max_args_bytes: int = DEFAULT_CAPABILITY_MAX_ARGS_BYTES
    strict_plain_objects: bool = True


@dataclass(frozen=True)
class ToolCallInvocation:
    """Proposed MCP tool invocation evaluated against a capability contract."""

    tool_name: str
    args: Any = _UNSET
    taint: Any = _UNSET
    action_class: Any = _UNSET
    download: Any = _UNSET
    timestamp: Any = _UNSET


@dataclass(frozen=True)
class CapabilityViolation:
    """Single structured capability-contract violation (zero-echo)."""

    code: CapabilityDenyCode
    category: ViolationCategory
    rule_id: str
    message: str
    field_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "category": self.category,
            "ruleId": self.rule_id,
            "message": self.message,
        }
        if self.field_path is not None:
            out["fieldPath"] = self.field_path
        return out


@dataclass(frozen=True)
class CapabilityDecision:
    """Structured, zero-echo, audit-ready capability gate decision."""

    allowed: bool
    decision: Literal["allow", "deny"]
    rule_id: str
    tool_name: str
    action_class: ToolActionClass
    tainted: bool
    contract_id: str | None
    checked_categories: tuple[str, ...]
    violations: tuple[CapabilityViolation, ...]
    timestamp: str
    audit_event: dict[str, Any]
    code: CapabilityDenyCode | None = None
    reason: str | None = None
    recovery_hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "allowed": self.allowed,
            "decision": self.decision,
            "ruleId": self.rule_id,
            "toolName": self.tool_name,
            "actionClass": self.action_class,
            "tainted": self.tainted,
            "contractId": self.contract_id,
            "checkedCategories": list(self.checked_categories),
            "violations": [v.to_dict() for v in self.violations],
            "timestamp": self.timestamp,
            "auditEvent": dict(self.audit_event),
        }
        if self.code is not None:
            out["code"] = self.code
        if self.reason is not None:
            out["reason"] = self.reason
        if self.recovery_hint is not None:
            out["recoveryHint"] = self.recovery_hint
        return out


class CapabilityDeniedError(Exception):
    """Raised by :func:`assert_tool_call_allowed` when a call fails closed."""

    def __init__(self, decision: CapabilityDecision) -> None:
        code: CapabilityDenyCode = decision.code or "CAP_CONTRACT_INVALID"
        reason = decision.reason or "Blocked by capability contract policy"
        super().__init__(
            f"Blocked by mcp-cordon capability contract ({code}): {reason}"
        )
        self.allowed = False
        self.code = code
        self.rpc_code = MCP_CORDON_BLOCKED_CODE
        self.rule_id = decision.rule_id
        self.reason = reason
        self.recovery_hint: str = decision.recovery_hint or resolve_recovery_hint(
            category="capability", reason=code, rule_id=decision.rule_id
        )
        self.decision = decision


def _is_plain_dict(value: Any) -> bool:
    return type(value) is dict


def _is_strict_int(value: Any) -> bool:
    return type(value) is int


def _is_positive_int(value: Any) -> bool:
    return type(value) is int and value >= 1


def _has_dangerous_key(obj: dict[Any, Any]) -> str | None:
    for key in obj:
        if isinstance(key, str) and key in _DANGEROUS_KEYS:
            return key
    return None


def _is_ascii_alpha(code: int) -> bool:
    return (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_scheme_char(code: int) -> bool:
    return (
        _is_ascii_alpha(code)
        or (0x30 <= code <= 0x39)
        or code in (0x2B, 0x2D, 0x2E)
    )


def _is_url_stop_char(code: int, in_ipv6_bracket: bool) -> bool:
    if in_ipv6_bracket:
        return code <= 0x20 or code in (
            0x22,
            0x27,
            0x3C,
            0x3E,
            0x60,
            0x7B,
            0x7D,
            0x5C,
            0x28,
            0x29,
            0x2C,
            0x3B,
        )
    return code <= 0x20 or code in (
        0x22,
        0x27,
        0x3C,
        0x3E,
        0x60,
        0x7B,
        0x7D,
        0x5B,
        0x5D,
        0x28,
        0x29,
        0x2C,
        0x3B,
    )


def _scan_url_end_linear(text: str, after_scheme_sep: int) -> int:
    length = len(text)
    end = after_scheme_sep
    in_authority = True
    in_ipv6_bracket = False
    bracket_allowed_at = after_scheme_sep

    while end < length:
        code = ord(text[end])
        if in_ipv6_bracket:
            if code == 0x5D:  # ']'
                in_ipv6_bracket = False
                end += 1
                continue
            if _is_url_stop_char(code, True):
                break
            end += 1
            continue

        if in_authority:
            if code == 0x5B and end == bracket_allowed_at:  # '['
                in_ipv6_bracket = True
                end += 1
                continue
            if code == 0x40:  # '@'
                bracket_allowed_at = end + 1
                end += 1
                continue
            if code in (0x2F, 0x3F, 0x23):  # '/', '?', '#'
                in_authority = False

        if _is_url_stop_char(code, False):
            break
        end += 1

    return end


def _strip_trailing_url_punct(url: str) -> str:
    end = len(url)
    while end > 0 and ord(url[end - 1]) in (0x2E, 0x21, 0x3F, 0x3A):
        end -= 1
    return url[:end]


def _extract_urls_linear(text: str) -> list[str]:
    """Strictly O(N) extractor for URLs embedded anywhere in text (including IPv6 literals)."""
    urls: list[str] = []
    seen: set[str] = set()
    length = len(text)
    pos = text.find("://")
    while pos != -1:
        start = pos
        while start > 0 and _is_scheme_char(ord(text[start - 1])):
            start -= 1
        if start < pos and _is_ascii_alpha(ord(text[start])):
            prev_code = ord(text[start - 1]) if start > 0 else 0
            valid_boundary = start == 0 or (
                not _is_scheme_char(prev_code) and prev_code != 0x5F
            )
            if valid_boundary:
                end = _scan_url_end_linear(text, pos + 3)
                candidate = _strip_trailing_url_punct(text[start:end])
                if len(candidate) > pos - start + 3 and candidate not in seen:
                    seen.add(candidate)
                    urls.append(candidate)
                pos = text.find("://", end)
                continue
        pos = text.find("://", pos + 3)

    lower = text.lower()
    fpos = lower.find("file:/")
    while fpos != -1:
        prev = ord(text[fpos - 1]) if fpos > 0 else 0
        ok_prev = fpos == 0 or (
            not _is_scheme_char(prev) and prev not in (0x5F, 0x2F)
        )
        if ok_prev and not lower.startswith("file://", fpos):
            end = fpos + 6
            while end < length and not _is_url_stop_char(ord(text[end]), False):
                end += 1
            candidate = _strip_trailing_url_punct(text[fpos:end])
            if candidate not in seen:
                seen.add(candidate)
                urls.append(candidate)
            fpos = lower.find("file:/", end)
            continue
        fpos = lower.find("file:/", fpos + 6)

    return urls


_ANSI_ESCAPE_RE = re.compile(
    r"(?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c)|[\x1b\x9b]"
)


def _is_invisible_cp(cp: int) -> bool:
    return (
        cp in (0x00AD, 0x034F, 0x061C, 0x180E, 0xFEFF)
        or 0x200B <= cp <= 0x200F
        or 0x202A <= cp <= 0x202E
        or 0x2060 <= cp <= 0x2064
        or 0x2066 <= cp <= 0x2069
        or 0xFE00 <= cp <= 0xFE0F
        or 0xE0000 <= cp <= 0xE007F
        or 0xE0100 <= cp <= 0xE01EF
    )


def _strip_ansi_and_invisible(raw: str) -> str:
    no_ansi = (
        _ANSI_ESCAPE_RE.sub("", raw)
        if ("\x1b" in raw or "\x9b" in raw)
        else raw
    )
    if not any(_is_invisible_cp(ord(ch)) for ch in no_ansi):
        return no_ansi
    return "".join(ch for ch in no_ansi if not _is_invisible_cp(ord(ch)))


def _hex_val(code: int) -> int:
    if 0x30 <= code <= 0x39:
        return code - 0x30
    if 0x41 <= code <= 0x46:
        return code - 0x37
    if 0x61 <= code <= 0x66:
        return code - 0x57
    return -1


def _percent_decode_once_linear(raw: str) -> str:
    if "%" not in raw:
        return raw
    length = len(raw)
    out: list[str] = []
    i = 0
    while i < length:
        if raw[i] == "%" and i + 2 < length:
            h1 = _hex_val(ord(raw[i + 1]))
            h2 = _hex_val(ord(raw[i + 2]))
            if h1 != -1 and h2 != -1:
                buf = bytearray()
                j = i
                while j + 2 < length and raw[j] == "%":
                    a = _hex_val(ord(raw[j + 1]))
                    b = _hex_val(ord(raw[j + 2]))
                    if a == -1 or b == -1:
                        break
                    buf.append((a << 4) | b)
                    j += 3
                out.append(buf.decode("utf-8", errors="replace"))
                i = j
                continue
        out.append(raw[i])
        i += 1
    return "".join(out)


def _build_normalized_scan_views(raw: str) -> list[str]:
    views: list[str] = [raw]
    seen: set[str] = {raw}

    def _push(v: str) -> None:
        if v and v not in seen:
            seen.add(v)
            views.append(v)

    stripped = _strip_ansi_and_invisible(raw)
    nfkc = unicodedata.normalize("NFKC", stripped)
    _push(stripped)
    _push(nfkc)

    decoded = nfkc
    for _ in range(2):
        if "%" not in decoded:
            break
        nxt = _percent_decode_once_linear(decoded)
        if nxt == decoded:
            break
        decoded = nxt
        _push(unicodedata.normalize("NFKC", _strip_ansi_and_invisible(decoded)))
    return views


def _has_bare_metadata_host(text: str) -> str | None:
    lower = text.lower()
    length = len(lower)
    for host in _METADATA_HOST_LITERALS:
        hlen = len(host)
        idx = lower.find(host)
        while idx != -1:
            before = ord(lower[idx - 1]) if idx > 0 else 0
            after_idx = idx + hlen
            after = ord(lower[after_idx]) if after_idx < length else 0
            before_ok = idx == 0 or (
                not (0x30 <= before <= 0x39 or 0x61 <= before <= 0x7A)
                and before not in (0x2E, 0x2D)
            )
            after_ok = after_idx == length or (
                not (0x30 <= after <= 0x39 or 0x61 <= after <= 0x7A)
                and after not in (0x2E, 0x2D)
            )
            if before_ok and after_ok:
                return host
            idx = lower.find(host, idx + hlen)
    return None


def _is_path_like_key(key: str) -> bool:
    return key.lower() in _PATH_LIKE_KEYS or bool(_PATH_KEY_SUFFIX_RE.search(key))


def _looks_like_filesystem_path(value: str) -> bool:
    trimmed = value.strip()
    if not trimmed or "\n" in trimmed or "\r" in trimmed:
        return False
    lower = trimmed.lower()
    if lower.startswith("http://") or lower.startswith("https://"):
        return False
    if (
        trimmed.startswith("/")
        or trimmed.startswith("~/")
        or trimmed == "~"
        or trimmed.startswith("./")
        or trimmed.startswith("../")
        or trimmed == ".."
        or trimmed.startswith(".\\")
        or trimmed.startswith("..\\")
        or lower.startswith("file:")
        or bool(_WIN_DRIVE_RE.match(trimmed))
    ):
        return True
    return False


def _is_path_token_sep(code: int) -> bool:
    return code <= 0x20 or code in (
        0x22,
        0x27,
        0x3B,
        0x2C,
        0x3A,
        0x3D,
        0x28,
        0x29,
        0x5B,
        0x5D,
        0x7B,
        0x7D,
        0x3C,
        0x3E,
        0x60,
        0x7C,
        0x26,
    )


def _detect_embedded_sensitive_path_token(text: str) -> str | None:
    normalized = text.replace("\\", "/").lower()
    for needle in _SENSITIVE_PATH_SUBSTRINGS:
        if needle in normalized:
            return needle
    length = len(normalized)
    i = 0
    while i < length:
        while i < length and _is_path_token_sep(ord(normalized[i])):
            i += 1
        start = i
        while i < length and not _is_path_token_sep(ord(normalized[i])):
            i += 1
        if start < i:
            token = normalized[start:i]
            base = token.rsplit("/", 1)[-1]
            if base in _SENSITIVE_EXACT_TOKENS:
                return base
            if base.startswith(".env.") and base not in (
                ".env.example",
                ".env.sample",
                ".env.template",
            ):
                return ".env.*"
            if len(base) > 4 and (base.endswith(".pem") or base.endswith(".key")):
                if _FILENAME_KEY_PEM_RE.match(base) and not base.startswith(
                    ("dict.", "obj.", "item.")
                ):
                    return "*.pem" if base.endswith(".pem") else "*.key"
    return None


def _tokenize_tool_name(tool_name: str) -> list[str]:
    tokens: list[str] = []
    buf: list[str] = []
    for ch in tool_name:
        code = ord(ch)
        is_upper = 0x41 <= code <= 0x5A
        is_lower = 0x61 <= code <= 0x7A
        is_digit = 0x30 <= code <= 0x39
        if not (is_upper or is_lower or is_digit):
            if buf:
                tokens.append("".join(buf).lower())
                buf = []
            continue
        if is_upper and buf:
            prev_code = ord(buf[-1])
            if 0x61 <= prev_code <= 0x7A:
                tokens.append("".join(buf).lower())
                buf = [ch]
                continue
        buf.append(ch)
    if buf:
        tokens.append("".join(buf).lower())
    return tokens


def _infer_tool_action_class(tool_name: str) -> ToolActionClass:
    tokens = _tokenize_tool_name(tool_name)
    for t in tokens:
        if t in _ACTION_KEYWORDS_PRIVILEGED:
            return "privileged"
    for t in tokens:
        if t in _ACTION_KEYWORDS_SECRET:
            return "secret"
    for t in tokens:
        if t in _ACTION_KEYWORDS_EXEC:
            return "exec"
    for t in tokens:
        if t in _ACTION_KEYWORDS_OUTBOUND:
            return "outbound"
    for t in tokens:
        if t in _ACTION_KEYWORDS_WRITE:
            return "write"
    for t in tokens:
        if t in _ACTION_KEYWORDS_READ:
            return "read"
    return "other"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _is_leap_year(year: int) -> bool:
    return (year % 4 == 0 and year % 100 != 0) or year % 400 == 0


def _days_in_month(year: int, month: int) -> int:
    if month == 2:
        return 29 if _is_leap_year(year) else 28
    if month in (4, 6, 9, 11):
        return 30
    return 31


def _is_valid_iso_timestamp(raw: str) -> bool:
    if not _ISO_8601_TIMESTAMP_RE.match(raw):
        return False
    year = int(raw[0:4])
    month = int(raw[5:7])
    day = int(raw[8:10])
    if month < 1 or month > 12:
        return False
    return 1 <= day <= _days_in_month(year, month)


def _resolve_timestamp(raw: Any) -> str | None:
    if raw is _UNSET:
        return _now_iso()
    if isinstance(raw, str):
        trimmed = raw.strip()
        if _is_valid_iso_timestamp(trimmed):
            return trimmed
    return None


def _is_non_empty_str_sequence(value: Any) -> bool:
    if not isinstance(value, (list, tuple)):
        return False
    return all(isinstance(item, str) and len(item.strip()) > 0 for item in value)


def _is_str_sequence(value: Any) -> bool:
    if not isinstance(value, (list, tuple)):
        return False
    return all(isinstance(item, str) for item in value)


def _validate_value_shape(
    value: Any,
    strict_plain_objects: bool,
    max_depth: int,
    max_nodes: int,
    depth: int,
    state: list[int],
    ancestors: set[int],
    field_path: str,
) -> CapabilityViolation | None:
    state[0] += 1
    if state[0] > max_nodes:
        return CapabilityViolation(
            code="CAP_DEPTH_LIMIT_EXCEEDED",
            category="tool",
            rule_id="cap_node_limit_exceeded",
            field_path=field_path,
            message=f"Total visited node count exceeds maximum limit of {max_nodes}",
        )
    if depth > max_depth:
        return CapabilityViolation(
            code="CAP_DEPTH_LIMIT_EXCEEDED",
            category="tool",
            rule_id="cap_depth_limit_exceeded",
            field_path=field_path,
            message=f"Nesting depth exceeds maximum limit of {max_depth}",
        )
    if value is None or isinstance(value, (str, bool)):
        return None
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return CapabilityViolation(
                code="CAP_INVOCATION_INVALID",
                category="tool",
                rule_id="cap_non_finite_number",
                field_path=field_path,
                message="Non-finite numeric value is not permitted",
            )
        return None
    if isinstance(value, list):
        obj_id = id(value)
        if obj_id in ancestors:
            return CapabilityViolation(
                code="CAP_DEPTH_LIMIT_EXCEEDED",
                category="tool",
                rule_id="cap_circular_reference",
                field_path=field_path,
                message="Circular reference detected in object graph",
            )
        ancestors.add(obj_id)
        try:
            for idx, item in enumerate(value):
                err = _validate_value_shape(
                    item,
                    strict_plain_objects,
                    max_depth,
                    max_nodes,
                    depth + 1,
                    state,
                    ancestors,
                    f"{field_path}[{idx}]",
                )
                if err is not None:
                    return err
        finally:
            ancestors.discard(obj_id)
        return None
    if isinstance(value, dict):
        if not _is_plain_dict(value):
            if strict_plain_objects:
                return CapabilityViolation(
                    code="CAP_PROTOTYPE_POLLUTION_DENIED",
                    category="tool",
                    rule_id="cap_non_plain_object_denied",
                    field_path=field_path,
                    message="Non-plain object instance is rejected fail-closed",
                )
            return CapabilityViolation(
                code="CAP_INVOCATION_INVALID",
                category="tool",
                rule_id="cap_unsupported_value_type",
                field_path=field_path,
                message=f'Unsupported value type "{type(value).__name__}" is not permitted',
            )
        obj_id = id(value)
        if obj_id in ancestors:
            return CapabilityViolation(
                code="CAP_DEPTH_LIMIT_EXCEEDED",
                category="tool",
                rule_id="cap_circular_reference",
                field_path=field_path,
                message="Circular reference detected in object graph",
            )
        bad_key = _has_dangerous_key(value)
        if bad_key is not None:
            return CapabilityViolation(
                code="CAP_PROTOTYPE_POLLUTION_DENIED",
                category="tool",
                rule_id=f"cap_prototype_pollution_key:{bad_key}",
                field_path=field_path,
                message=f'Prototype-pollution key "{bad_key}" is rejected fail-closed',
            )
        ancestors.add(obj_id)
        try:
            for key, item in value.items():
                if not isinstance(key, str):
                    return CapabilityViolation(
                        code="CAP_INVOCATION_INVALID",
                        category="tool",
                        rule_id="cap_non_string_key",
                        field_path=field_path,
                        message="Object keys must be strings",
                    )
                next_path = f"{field_path}.{key}" if field_path else key
                err = _validate_value_shape(
                    item,
                    strict_plain_objects,
                    max_depth,
                    max_nodes,
                    depth + 1,
                    state,
                    ancestors,
                    next_path,
                )
                if err is not None:
                    return err
        finally:
            ancestors.discard(obj_id)
        return None
    if strict_plain_objects:
        return CapabilityViolation(
            code="CAP_PROTOTYPE_POLLUTION_DENIED",
            category="tool",
            rule_id="cap_non_plain_object_denied",
            field_path=field_path,
            message="Non-plain object instance is rejected fail-closed",
        )
    return CapabilityViolation(
        code="CAP_INVOCATION_INVALID",
        category="tool",
        rule_id="cap_unsupported_value_type",
        field_path=field_path,
        message=f'Unsupported value type "{type(value).__name__}" is not permitted',
    )


def _map_egress_deny_reason(reason: str | None) -> tuple[CapabilityDenyCode, str]:
    if reason == "ssrf_blocked":
        return "CAP_EGRESS_SSRF_BLOCKED", "cap_egress_ssrf_blocked"
    if reason == "host_blocked":
        return "CAP_EGRESS_SSRF_BLOCKED", "cap_egress_host_blocked"
    if reason in ("protocol_not_allowed", "protocol_downgrade"):
        return "CAP_EGRESS_PROTOCOL_NOT_ALLOWED", "cap_egress_protocol_not_allowed"
    if reason in ("domain_not_allowed", "port_not_allowed"):
        return "CAP_EGRESS_HOST_NOT_ALLOWED", f"cap_egress_{reason}"
    return "CAP_EGRESS_URL_INVALID", f"cap_egress_{reason or 'invalid_url'}"


def _make_decision(
    *,
    allowed: bool,
    tool_name: str,
    action_class: ToolActionClass,
    tainted: bool,
    contract_id: str | None,
    checked_categories: list[str],
    violations: list[CapabilityViolation],
    timestamp: str,
) -> CapabilityDecision:
    safe_tool_name = sanitize_audit_tool_name(tool_name) or "unknown_tool"
    primary = violations[0] if violations else None
    rule_id = sanitize_audit_rule_id(primary.rule_id) if primary else "cap_allow"
    audit_category: ViolationCategory = primary.category if primary else "tool"
    audit_event: dict[str, Any] = {
        "ruleId": rule_id,
        "category": audit_category,
        "direction": "inbound",
        "action": "audited" if allowed else "blocked",
        "timestamp": timestamp,
        "toolName": safe_tool_name,
    }
    recovery_hint = (
        None
        if allowed
        else resolve_recovery_hint(
            category=primary.category if primary else "capability",
            reason=primary.code if primary else None,
            rule_id=primary.rule_id if primary else rule_id,
        )
    )
    return CapabilityDecision(
        allowed=allowed,
        decision="allow" if allowed else "deny",
        code=primary.code if primary else None,
        rule_id=rule_id,
        reason=primary.message if primary else None,
        tool_name=tool_name,
        action_class=action_class,
        tainted=tainted,
        contract_id=contract_id,
        checked_categories=tuple(checked_categories),
        violations=tuple(violations),
        timestamp=timestamp,
        audit_event=audit_event,
        recovery_hint=recovery_hint,
    )


def _contract_to_raw_dict(raw: Any) -> dict[str, Any] | None:
    if isinstance(raw, CapabilityContract):
        out: dict[str, Any] = {
            "allowPrivateNetworks": raw.allow_private_networks,
            "allowSecretAccess": raw.allow_secret_access,
            "allowTaintedOutbound": raw.allow_tainted_outbound,
            "allowTaintedPrivileged": raw.allow_tainted_privileged,
            "allowDownloads": raw.allow_downloads,
            "maxDepth": raw.max_depth,
            "maxNodes": raw.max_nodes,
            "maxArgsBytes": raw.max_args_bytes,
            "strictPlainObjects": raw.strict_plain_objects,
        }
        if raw.id is not None:
            out["id"] = raw.id
        if raw.allowed_tools is not None:
            out["allowedTools"] = list(raw.allowed_tools)
        if raw.denied_tools is not None:
            out["deniedTools"] = list(raw.denied_tools)
        if raw.allowed_action_classes is not None:
            out["allowedActionClasses"] = list(raw.allowed_action_classes)
        if raw.allowed_outbound_hosts is not None:
            out["allowedOutboundHosts"] = list(raw.allowed_outbound_hosts)
        if raw.allowed_outbound_protocols is not None:
            out["allowedOutboundProtocols"] = list(raw.allowed_outbound_protocols)
        if raw.allowed_outbound_ports is not None:
            out["allowedOutboundPorts"] = list(raw.allowed_outbound_ports)
        if raw.blocked_hosts is not None:
            out["blockedHosts"] = list(raw.blocked_hosts)
        if raw.blocked_cidrs is not None:
            out["blockedCidrs"] = list(raw.blocked_cidrs)
        if raw.allowed_read_paths is not None:
            out["allowedReadPaths"] = list(raw.allowed_read_paths)
        if raw.allowed_write_paths is not None:
            out["allowedWritePaths"] = list(raw.allowed_write_paths)
        if raw.download_policy is not None:
            out["downloadPolicy"] = raw.download_policy
        if raw.allowed_arg_keys_by_tool is not None:
            out["allowedArgKeysByTool"] = dict(raw.allowed_arg_keys_by_tool)
        if raw.base_dir is not None:
            out["baseDir"] = raw.base_dir
        return out
    if _is_plain_dict(raw):
        return raw
    return None


def _validate_contract(
    raw: Any,
) -> tuple[dict[str, Any] | None, str | None, CapabilityViolation | None]:
    cfg = _contract_to_raw_dict(raw)
    if cfg is None:
        return (
            None,
            None,
            CapabilityViolation(
                code="CAP_CONTRACT_INVALID",
                category="tool",
                rule_id="cap_contract_invalid",
                message="Capability contract must be a plain object",
            ),
        )
    bad_key = _has_dangerous_key(cfg)
    if bad_key is not None:
        return (
            None,
            None,
            CapabilityViolation(
                code="CAP_PROTOTYPE_POLLUTION_DENIED",
                category="tool",
                rule_id=f"cap_prototype_pollution_key:{bad_key}",
                message=f'Capability contract contains forbidden key "{bad_key}"',
            ),
        )

    contract_id: str | None = None
    if cfg.get("id") is not None:
        raw_id = cfg["id"]
        if not isinstance(raw_id, str) or len(raw_id.strip()) == 0:
            return (
                None,
                None,
                CapabilityViolation(
                    code="CAP_CONTRACT_INVALID",
                    category="tool",
                    rule_id="cap_contract_invalid_id",
                    message="contract.id must be a non-empty string when provided",
                ),
            )
        contract_id = sanitize_audit_rule_id(raw_id)

    for field_name in (
        "allowedTools",
        "deniedTools",
        "allowedOutboundHosts",
        "allowedOutboundProtocols",
        "blockedHosts",
        "blockedCidrs",
        "allowedReadPaths",
        "allowedWritePaths",
    ):
        if field_name in cfg:
            if not _is_non_empty_str_sequence(cfg[field_name]):
                return (
                    None,
                    None,
                    CapabilityViolation(
                        code="CAP_CONTRACT_INVALID",
                        category="tool",
                        rule_id=f"cap_contract_invalid_{field_name}",
                        message=f"contract.{field_name} must be an array of non-empty strings",
                    ),
                )

    if "allowedActionClasses" in cfg:
        ac_list = cfg["allowedActionClasses"]
        if not _is_str_sequence(ac_list) or not all(
            c in _VALID_ACTION_CLASSES for c in ac_list
        ):
            return (
                None,
                None,
                CapabilityViolation(
                    code="CAP_CONTRACT_INVALID",
                    category="tool",
                    rule_id="cap_contract_invalid_action_classes",
                    message="contract.allowedActionClasses contains an invalid action class",
                ),
            )

    if "allowedOutboundPorts" in cfg:
        ports = cfg["allowedOutboundPorts"]
        if not isinstance(ports, (list, tuple)) or not all(
            _is_strict_int(p) and 1 <= p <= 65535 for p in ports
        ):
            return (
                None,
                None,
                CapabilityViolation(
                    code="CAP_CONTRACT_INVALID",
                    category="egress",
                    rule_id="cap_contract_invalid_ports",
                    message="contract.allowedOutboundPorts must be integers between 1 and 65535",
                ),
            )

    for bool_field in (
        "allowPrivateNetworks",
        "allowSecretAccess",
        "allowTaintedOutbound",
        "allowTaintedPrivileged",
        "allowDownloads",
        "strictPlainObjects",
    ):
        if bool_field in cfg:
            if type(cfg[bool_field]) is not bool:
                return (
                    None,
                    None,
                    CapabilityViolation(
                        code="CAP_CONTRACT_INVALID",
                        category="tool",
                        rule_id=f"cap_contract_invalid_{bool_field}",
                        message=f"contract.{bool_field} must be a boolean",
                    ),
                )

    if "baseDir" in cfg:
        if not isinstance(cfg["baseDir"], str) or len(cfg["baseDir"].strip()) == 0:
            return (
                None,
                None,
                CapabilityViolation(
                    code="CAP_CONTRACT_INVALID",
                    category="path",
                    rule_id="cap_contract_invalid_base_dir",
                    message="contract.baseDir must be a non-empty string",
                ),
            )

    if "maxDepth" in cfg:
        if not _is_positive_int(cfg["maxDepth"]) or cfg["maxDepth"] > MAX_CAPABILITY_MAX_DEPTH:
            return (
                None,
                None,
                CapabilityViolation(
                    code="CAP_CONTRACT_INVALID",
                    category="tool",
                    rule_id="cap_contract_invalid_max_depth",
                    message=(
                        "contract.maxDepth must be an integer between "
                        f"1 and {MAX_CAPABILITY_MAX_DEPTH}"
                    ),
                ),
            )

    if "maxNodes" in cfg:
        if not _is_positive_int(cfg["maxNodes"]) or cfg["maxNodes"] > MAX_CAPABILITY_MAX_NODES:
            return (
                None,
                None,
                CapabilityViolation(
                    code="CAP_CONTRACT_INVALID",
                    category="tool",
                    rule_id="cap_contract_invalid_max_nodes",
                    message=(
                        "contract.maxNodes must be an integer between "
                        f"1 and {MAX_CAPABILITY_MAX_NODES}"
                    ),
                ),
            )

    if "maxArgsBytes" in cfg:
        if not _is_positive_int(cfg["maxArgsBytes"]):
            return (
                None,
                None,
                CapabilityViolation(
                    code="CAP_CONTRACT_INVALID",
                    category="tool",
                    rule_id="cap_contract_invalid_max_args_bytes",
                    message="contract.maxArgsBytes must be a positive integer",
                ),
            )

    if "downloadPolicy" in cfg:
        dp_raw = cfg["downloadPolicy"]
        valid_verdicts = ("allow", "quarantine", "block")
        if isinstance(dp_raw, DownloadPolicyOptions):
            dp_dict: dict[str, Any] = {
                "maxBytes": dp_raw.max_bytes,
                "allowedContentTypes": list(dp_raw.allowed_content_types),
                "allowedExtensions": list(dp_raw.allowed_extensions),
                "archiveAction": dp_raw.archive_action,
                "oleAction": dp_raw.ole_action,
            }
        elif _is_plain_dict(dp_raw):
            bad_dl_key = _has_dangerous_key(dp_raw)
            if bad_dl_key is not None:
                return (
                    None,
                    None,
                    CapabilityViolation(
                        code="CAP_PROTOTYPE_POLLUTION_DENIED",
                        category="download",
                        rule_id=f"cap_prototype_pollution_key:{bad_dl_key}",
                        message=f'contract.downloadPolicy contains forbidden key "{bad_dl_key}"',
                    ),
                )
            dp_dict = dp_raw
        else:
            return (
                None,
                None,
                CapabilityViolation(
                    code="CAP_CONTRACT_INVALID",
                    category="download",
                    rule_id="cap_contract_invalid_download_policy",
                    message="contract.downloadPolicy must be a plain object",
                ),
            )
        for mb_key in ("maxBytes", "max_bytes"):
            if mb_key in dp_dict:
                mb = dp_dict[mb_key]
                if (
                    isinstance(mb, bool)
                    or not isinstance(mb, (int, float))
                    or not math.isfinite(mb)
                    or mb < 0
                ):
                    return (
                        None,
                        None,
                        CapabilityViolation(
                            code="CAP_CONTRACT_INVALID",
                            category="download",
                            rule_id="cap_contract_invalid_download_policy",
                            message="contract.downloadPolicy.maxBytes must be a finite non-negative number",
                        ),
                    )
        for seq_key in (
            "allowedContentTypes",
            "allowed_content_types",
            "allowedExtensions",
            "allowed_extensions",
        ):
            if seq_key in dp_dict and not _is_non_empty_str_sequence(dp_dict[seq_key]):
                return (
                    None,
                    None,
                    CapabilityViolation(
                        code="CAP_CONTRACT_INVALID",
                        category="download",
                        rule_id="cap_contract_invalid_download_policy",
                        message=f"contract.downloadPolicy.{seq_key} must be an array of non-empty strings",
                    ),
                )
        for act_key in ("archiveAction", "archive_action", "oleAction", "ole_action"):
            if act_key in dp_dict:
                av = dp_dict[act_key]
                if not isinstance(av, str) or av not in valid_verdicts:
                    return (
                        None,
                        None,
                        CapabilityViolation(
                            code="CAP_CONTRACT_INVALID",
                            category="download",
                            rule_id="cap_contract_invalid_download_policy",
                            message=f"contract.downloadPolicy.{act_key} must be allow, quarantine, or block",
                        ),
                    )

    if "allowedArgKeysByTool" in cfg:
        arg_map = cfg["allowedArgKeysByTool"]
        if not _is_plain_dict(arg_map):
            return (
                None,
                None,
                CapabilityViolation(
                    code="CAP_CONTRACT_INVALID",
                    category="tool",
                    rule_id="cap_contract_invalid_allowed_arg_keys",
                    message="contract.allowedArgKeysByTool must be a plain object",
                ),
            )
        bad_map_key = _has_dangerous_key(arg_map)
        if bad_map_key is not None:
            return (
                None,
                None,
                CapabilityViolation(
                    code="CAP_PROTOTYPE_POLLUTION_DENIED",
                    category="tool",
                    rule_id=f"cap_prototype_pollution_key:{bad_map_key}",
                    message=f'contract.allowedArgKeysByTool contains forbidden key "{bad_map_key}"',
                ),
            )
        for pat, keys in arg_map.items():
            if not isinstance(pat, str) or not pat or not _is_str_sequence(keys):
                return (
                    None,
                    None,
                    CapabilityViolation(
                        code="CAP_CONTRACT_INVALID",
                        category="tool",
                        rule_id="cap_contract_invalid_allowed_arg_keys",
                        message="contract.allowedArgKeysByTool entries must be arrays of strings",
                    ),
                )

    return cfg, contract_id, None


def _resolve_allowed_arg_keys_for_tool(
    tool_name: str, arg_map: Mapping[str, Sequence[str]] | None
) -> Sequence[str] | None:
    if not arg_map:
        return None
    if tool_name in arg_map:
        return arg_map[tool_name]
    best_pattern: str | None = None
    best_literals = -1
    for pattern in arg_map:
        if ("*" in pattern or "?" in pattern) and tool_glob_to_regex(pattern).search(
            tool_name
        ):
            literals = sum(1 for ch in pattern if ch not in ("*", "?"))
            if literals > best_literals or (
                literals == best_literals
                and (best_pattern is None or pattern < best_pattern)
            ):
                best_literals = literals
                best_pattern = pattern
    return arg_map[best_pattern] if best_pattern is not None else None


def _invocation_to_raw_dict(raw: Any) -> dict[str, Any] | None:
    if isinstance(raw, ToolCallInvocation):
        out: dict[str, Any] = {"toolName": raw.tool_name}
        if raw.args is not _UNSET:
            out["args"] = raw.args
        if raw.taint is not _UNSET:
            out["taint"] = raw.taint
        if raw.action_class is not _UNSET:
            out["actionClass"] = raw.action_class
        if raw.download is not _UNSET:
            out["download"] = raw.download
        if raw.timestamp is not _UNSET:
            out["timestamp"] = raw.timestamp
        return out
    if _is_plain_dict(raw):
        return raw
    return None


def evaluate_tool_call(
    invocation: ToolCallInvocation | Mapping[str, Any],
    contract: CapabilityContract | Mapping[str, Any],
) -> CapabilityDecision:
    """Evaluate a proposed tool invocation against a deny-by-default capability contract.

    Never raises on policy denials; always returns a structured, zero-echo,
    audit-ready :class:`CapabilityDecision`.
    """
    fallback_ts = _now_iso()
    cfg, contract_id, contract_err = _validate_contract(contract)
    if contract_err is not None or cfg is None:
        raw_tool = "unknown_tool"
        raw_ts = fallback_ts
        inv_preview = _invocation_to_raw_dict(invocation)
        if inv_preview is not None:
            if isinstance(inv_preview.get("toolName"), str):
                raw_tool = inv_preview["toolName"]
            parsed_ts = _resolve_timestamp(inv_preview.get("timestamp", _UNSET))
            if parsed_ts is not None:
                raw_ts = parsed_ts
        return _make_decision(
            allowed=False,
            tool_name=raw_tool,
            action_class="other",
            tainted=False,
            contract_id=None,
            checked_categories=["tool"],
            violations=[contract_err] if contract_err is not None else [],
            timestamp=raw_ts,
        )

    strict_plain_objects = bool(cfg.get("strictPlainObjects", True))
    max_depth = int(cfg.get("maxDepth", DEFAULT_CAPABILITY_MAX_DEPTH))
    max_nodes = int(cfg.get("maxNodes", DEFAULT_CAPABILITY_MAX_NODES))
    max_args_bytes = int(cfg.get("maxArgsBytes", DEFAULT_CAPABILITY_MAX_ARGS_BYTES))
    allow_secret_access = bool(cfg.get("allowSecretAccess", False))
    allow_tainted_outbound = bool(cfg.get("allowTaintedOutbound", False))
    allow_tainted_privileged = bool(cfg.get("allowTaintedPrivileged", False))
    allow_downloads = bool(cfg.get("allowDownloads", False))
    allow_private_networks = bool(cfg.get("allowPrivateNetworks", False))

    inv = _invocation_to_raw_dict(invocation)
    if inv is None:
        return _make_decision(
            allowed=False,
            tool_name="unknown_tool",
            action_class="other",
            tainted=False,
            contract_id=contract_id,
            checked_categories=["tool"],
            violations=[
                CapabilityViolation(
                    code="CAP_INVOCATION_INVALID",
                    category="tool",
                    rule_id="cap_invocation_invalid",
                    message="Tool call invocation must be a plain object",
                )
            ],
            timestamp=fallback_ts,
        )

    bad_inv_key = _has_dangerous_key(inv)
    if bad_inv_key is not None:
        return _make_decision(
            allowed=False,
            tool_name=(
                inv["toolName"]
                if isinstance(inv.get("toolName"), str)
                else "unknown_tool"
            ),
            action_class="other",
            tainted=False,
            contract_id=contract_id,
            checked_categories=["tool"],
            violations=[
                CapabilityViolation(
                    code="CAP_PROTOTYPE_POLLUTION_DENIED",
                    category="tool",
                    rule_id=f"cap_prototype_pollution_key:{bad_inv_key}",
                    message=f'Tool call invocation contains forbidden key "{bad_inv_key}"',
                )
            ],
            timestamp=fallback_ts,
        )

    timestamp = _resolve_timestamp(inv.get("timestamp", _UNSET))
    if timestamp is None:
        return _make_decision(
            allowed=False,
            tool_name=(
                inv["toolName"]
                if isinstance(inv.get("toolName"), str)
                else "unknown_tool"
            ),
            action_class="other",
            tainted=False,
            contract_id=contract_id,
            checked_categories=["tool"],
            violations=[
                CapabilityViolation(
                    code="CAP_INVOCATION_INVALID",
                    category="tool",
                    rule_id="cap_invocation_invalid_timestamp",
                    message="invocation.timestamp must be a valid ISO-8601 string",
                )
            ],
            timestamp=fallback_ts,
        )

    tool_name = inv.get("toolName")
    if (
        not isinstance(tool_name, str)
        or len(tool_name.strip()) == 0
        or bool(_CONTROL_CHARS_RE.search(tool_name))
    ):
        return _make_decision(
            allowed=False,
            tool_name="unknown_tool",
            action_class="other",
            tainted=False,
            contract_id=contract_id,
            checked_categories=["tool"],
            violations=[
                CapabilityViolation(
                    code="CAP_INVOCATION_INVALID",
                    category="tool",
                    rule_id="cap_invocation_invalid_tool_name",
                    message="invocation.toolName must be a non-empty string without control characters",
                )
            ],
            timestamp=timestamp,
        )

    raw_action = inv.get("actionClass", _UNSET)
    if raw_action is not _UNSET:
        if not isinstance(raw_action, str) or raw_action not in _VALID_ACTION_CLASSES:
            return _make_decision(
                allowed=False,
                tool_name=tool_name,
                action_class="other",
                tainted=False,
                contract_id=contract_id,
                checked_categories=["tool"],
                violations=[
                    CapabilityViolation(
                        code="CAP_INVOCATION_INVALID",
                        category="tool",
                        rule_id="cap_invocation_invalid_action_class",
                        message="invocation.actionClass is not a recognized action class",
                    )
                ],
                timestamp=timestamp,
            )
        action_class: ToolActionClass = raw_action  # type: ignore[assignment]
    else:
        action_class = _infer_tool_action_class(tool_name)

    checked_categories: list[str] = ["tool"]
    violations: list[CapabilityViolation] = []

    # 1. Tool allow/deny & action class
    denied_tools = cfg.get("deniedTools") or ()
    for pattern in denied_tools:
        if tool_glob_to_regex(pattern).search(tool_name):
            violations.append(
                CapabilityViolation(
                    code="CAP_TOOL_DENIED",
                    category="tool",
                    rule_id=f"cap_tool_denied:{pattern}",
                    message="Tool is explicitly denied by capability contract",
                )
            )
            break

    allowed_tools = cfg.get("allowedTools") or ()
    tool_allowed = len(allowed_tools) > 0 and any(
        tool_glob_to_regex(pattern).search(tool_name) for pattern in allowed_tools
    )
    if not tool_allowed and not any(v.code == "CAP_TOOL_DENIED" for v in violations):
        violations.append(
            CapabilityViolation(
                code="CAP_TOOL_NOT_ALLOWED",
                category="tool",
                rule_id="cap_tool_not_allowed",
                message="Tool is not declared in capability contract allowedTools",
            )
        )

    allowed_action_classes = cfg.get("allowedActionClasses")
    if allowed_action_classes is not None and action_class not in allowed_action_classes:
        violations.append(
            CapabilityViolation(
                code="CAP_ACTION_NOT_ALLOWED",
                category="tool",
                rule_id=f"cap_action_not_allowed:{action_class}",
                message=f'Action class "{action_class}" is not permitted by capability contract',
            )
        )

    # 2. Args shape, prototype pollution, depth, size, and allowedArgKeys
    checked_categories.append("args")
    has_args = "args" in inv
    args = inv.get("args", _UNSET)
    safe_args: dict[str, Any] | None = None
    if has_args:
        shape_err = _validate_value_shape(
            args, strict_plain_objects, max_depth, max_nodes, 0, [0], set(), "args"
        )
        if shape_err is not None:
            violations.append(shape_err)
        elif not _is_plain_dict(args):
            violations.append(
                CapabilityViolation(
                    code="CAP_INVOCATION_INVALID",
                    category="tool",
                    rule_id="cap_args_not_object",
                    field_path="args",
                    message="invocation.args must be a plain object when provided",
                )
            )
        else:
            serialized_bytes = len(
                json.dumps(args, ensure_ascii=False, separators=(",", ":")).encode(
                    "utf-8"
                )
            )
            if serialized_bytes > max_args_bytes:
                violations.append(
                    CapabilityViolation(
                        code="CAP_INVOCATION_INVALID",
                        category="size",
                        rule_id="cap_args_too_large",
                        field_path="args",
                        message=f"Tool arguments exceed maximum size of {max_args_bytes} bytes",
                    )
                )
            else:
                safe_args = args

    allowed_arg_keys = _resolve_allowed_arg_keys_for_tool(
        tool_name, cfg.get("allowedArgKeysByTool")
    )
    if allowed_arg_keys is not None and safe_args is not None:
        key_res = check_allowed_arg_keys(safe_args, allowed_arg_keys)
        if not key_res.allowed:
            first_unknown = key_res.unknown_keys[0] if key_res.unknown_keys else None
            violations.append(
                CapabilityViolation(
                    code="CAP_ARG_KEY_NOT_ALLOWED",
                    category="tool",
                    rule_id="cap_arg_key_not_allowed",
                    field_path=f"args.{first_unknown}" if first_unknown else "args",
                    message=(
                        "Tool arguments do not match expected object shape"
                        if key_res.invalid_shape
                        else f'Undeclared argument key "{first_unknown}" rejected'
                    ),
                )
            )

    # 3. Verify explicit taint metadata & scan args for nested taint / untrusted envelopes
    checked_categories.append("taint")
    tainted = False
    if "taint" in inv:
        raw_taint = inv["taint"]
        if not isinstance(raw_taint, Mapping) or (
            hasattr(raw_taint, "taint") and hasattr(raw_taint, "payload")
        ):
            if hasattr(raw_taint, "taint") and hasattr(raw_taint, "payload"):
                verify_res = verify_taint_metadata(
                    raw_taint.taint, payload=raw_taint.payload
                )
                if not verify_res.valid:
                    violations.append(
                        CapabilityViolation(
                            code="CAP_TAINT_INVALID",
                            category="injection",
                            rule_id=f"cap_taint_invalid:{verify_res.code or 'TAINT_METADATA_INVALID'}",
                            field_path="taint",
                            message=verify_res.reason
                            or "Taint metadata verification failed",
                        )
                    )
                elif (
                    verify_res.untrusted_origin is True
                    or verify_res.trust_tier == "untrusted"
                ):
                    tainted = True
            elif hasattr(raw_taint, "schema_version") and hasattr(
                raw_taint, "trust_tier"
            ):
                verify_res = verify_taint_metadata(raw_taint)
                if not verify_res.valid:
                    violations.append(
                        CapabilityViolation(
                            code="CAP_TAINT_INVALID",
                            category="injection",
                            rule_id=f"cap_taint_invalid:{verify_res.code or 'TAINT_METADATA_INVALID'}",
                            field_path="taint",
                            message=verify_res.reason
                            or "Taint metadata verification failed",
                        )
                    )
                elif (
                    verify_res.untrusted_origin is True
                    or verify_res.trust_tier == "untrusted"
                ):
                    tainted = True
            else:
                violations.append(
                    CapabilityViolation(
                        code="CAP_TAINT_INVALID",
                        category="injection",
                        rule_id="cap_taint_invalid",
                        field_path="taint",
                        message="invocation.taint must be a plain object",
                    )
                )
        elif not _is_plain_dict(raw_taint):
            violations.append(
                CapabilityViolation(
                    code="CAP_TAINT_INVALID",
                    category="injection",
                    rule_id="cap_taint_invalid",
                    field_path="taint",
                    message="invocation.taint must be a plain object",
                )
            )
        else:
            has_wrapper = "taint" in raw_taint and "payload" in raw_taint
            meta_candidate = raw_taint["taint"] if has_wrapper else raw_taint
            if has_wrapper:
                verify_res = verify_taint_metadata(
                    meta_candidate, payload=raw_taint["payload"]
                )
            else:
                verify_res = verify_taint_metadata(meta_candidate)
            if not verify_res.valid:
                violations.append(
                    CapabilityViolation(
                        code="CAP_TAINT_INVALID",
                        category="injection",
                        rule_id=f"cap_taint_invalid:{verify_res.code or 'TAINT_METADATA_INVALID'}",
                        field_path="taint",
                        message=verify_res.reason
                        or "Taint metadata verification failed",
                    )
                )
            elif (
                verify_res.untrusted_origin is True
                or verify_res.trust_tier == "untrusted"
            ):
                tainted = True

    if safe_args is not None:
        nested = scan_nested_taint(safe_args, max_depth=max_depth)
        if nested.limit_exceeded or nested.invalid_node_reason:
            violations.append(
                CapabilityViolation(
                    code="CAP_TAINT_INVALID",
                    category="injection",
                    rule_id=f"cap_taint_invalid:{nested.invalid_node_code or 'TAINT_METADATA_INVALID'}",
                    field_path="args",
                    message=nested.invalid_node_reason
                    or "Nested taint metadata validation failed",
                )
            )
        elif (
            nested.found_untrusted_envelope
            or nested.max_trust_tier == "untrusted"
            or any(
                n.untrusted_origin or n.trust_tier == "untrusted"
                for n in nested.tainted_nodes
            )
        ):
            tainted = True

    # 4. Inspect args strings for secrets, sensitive credential paths, filesystem paths, and URLs
    checked_categories.extend(["secret", "path", "egress"])
    saw_outbound_url = False

    egress_policy: dict[str, Any] = {
        "allowedDomains": list(cfg.get("allowedOutboundHosts") or ()),
        "allowedProtocols": list(cfg.get("allowedOutboundProtocols") or ("https:",)),
        "allowPrivateNetworks": allow_private_networks,
    }
    if cfg.get("allowedOutboundPorts") is not None:
        egress_policy["allowedPorts"] = list(cfg["allowedOutboundPorts"])
    if cfg.get("blockedHosts") is not None:
        egress_policy["blockedHosts"] = list(cfg["blockedHosts"])
    if cfg.get("blockedCidrs") is not None:
        egress_policy["blockedCidrs"] = list(cfg["blockedCidrs"])

    ssrf_probe_policy: dict[str, Any] = {
        "allowedDomains": [],
        "allowedProtocols": ["http:", "https:"],
        "allowPrivateNetworks": False,
    }
    if cfg.get("blockedHosts") is not None:
        ssrf_probe_policy["blockedHosts"] = list(cfg["blockedHosts"])
    if cfg.get("blockedCidrs") is not None:
        ssrf_probe_policy["blockedCidrs"] = list(cfg["blockedCidrs"])

    is_write_like = action_class in ("write", "exec", "privileged")
    active_allow_roots = (
        list(cfg["allowedWritePaths"])
        if is_write_like and cfg.get("allowedWritePaths") is not None
        else (
            list(cfg["allowedReadPaths"])
            if not is_write_like and cfg.get("allowedReadPaths") is not None
            else None
        )
    )
    base_dir = cfg.get("baseDir")

    def _enforce_path_candidate(
        candidate: str, field_path: str, is_file_uri: bool
    ) -> None:
        path_res = check_path(
            candidate,
            allow_roots=active_allow_roots if active_allow_roots else None,
            deny_globs=list(EXTRA_CREDENTIAL_DENY_GLOBS),
            use_default_deny_globs=True,
            base_dir=base_dir,
        )
        if not path_res.allowed:
            if path_res.reason == "denied_glob":
                if not allow_secret_access:
                    violations.append(
                        CapabilityViolation(
                            code="CAP_SECRET_PATH_DENIED",
                            category="secret",
                            rule_id=f"cap_secret_path:{path_res.rule_id or 'denied_glob'}",
                            field_path=field_path,
                            message=(
                                "Credential or sensitive file URI denied by default"
                                if is_file_uri
                                else "Credential or sensitive file path denied by default"
                            ),
                        )
                    )
                    return
                # allowSecretAccess: true MUST still enforce allowRoots confinement!
                if not active_allow_roots:
                    violations.append(
                        CapabilityViolation(
                            code="CAP_PATH_NOT_ALLOWED",
                            category="path",
                            rule_id="cap_path_no_allowed_roots",
                            field_path=field_path,
                            message=(
                                "File URI access denied: no allowed path roots declared"
                                if is_file_uri
                                else "Filesystem path access denied: no allowed path roots declared"
                            ),
                        )
                    )
                    return
                root_check = check_path(
                    candidate,
                    allow_roots=active_allow_roots,
                    deny_globs=[],
                    use_default_deny_globs=False,
                    base_dir=base_dir,
                )
                if not root_check.allowed:
                    violations.append(
                        CapabilityViolation(
                            code=(
                                "CAP_PATH_OUTSIDE_ROOTS"
                                if root_check.reason == "outside_allow_roots"
                                else "CAP_PATH_NOT_ALLOWED"
                            ),
                            category="path",
                            rule_id=f"cap_path:{root_check.rule_id or root_check.reason or 'denied'}",
                            field_path=field_path,
                            message=(
                                "File URI is outside permitted capability contract roots"
                                if is_file_uri
                                else "Filesystem path rejected by capability contract"
                            ),
                        )
                    )
                return
            violations.append(
                CapabilityViolation(
                    code=(
                        "CAP_PATH_OUTSIDE_ROOTS"
                        if path_res.reason == "outside_allow_roots"
                        else "CAP_PATH_NOT_ALLOWED"
                    ),
                    category="path",
                    rule_id=f"cap_path:{path_res.rule_id or path_res.reason or 'denied'}",
                    field_path=field_path,
                    message=(
                        "File URI is outside permitted capability contract roots"
                        if is_file_uri
                        else "Filesystem path rejected by capability contract"
                    ),
                )
            )
        elif not active_allow_roots:
            violations.append(
                CapabilityViolation(
                    code="CAP_PATH_NOT_ALLOWED",
                    category="path",
                    rule_id="cap_path_no_allowed_roots",
                    field_path=field_path,
                    message=(
                        "File URI access denied: no allowed path roots declared"
                        if is_file_uri
                        else "Filesystem path access denied: no allowed path roots declared"
                    ),
                )
            )

    def _inspect_string(val: str, field_path: str, key_name: str) -> None:
        nonlocal saw_outbound_url
        views = _build_normalized_scan_views(val)

        if not allow_secret_access:
            for view in views:
                secret_res = scan_text(view)
                if secret_res.matched and secret_res.matches:
                    first = secret_res.matches[0]
                    violations.append(
                        CapabilityViolation(
                            code="CAP_SECRET_EXFIL_DENIED",
                            category="secret",
                            rule_id=f"cap_secret_exfil:{first.rule_id}",
                            field_path=field_path,
                            message="Secret or credential material detected in tool arguments",
                        )
                    )
                    break

        checked_urls: set[str] = set()
        reported_bare_meta = False
        for view in views:
            urls = _extract_urls_linear(view)
            if not reported_bare_meta:
                bare_meta = _has_bare_metadata_host(view)
                if bare_meta is not None:
                    saw_outbound_url = True
                    reported_bare_meta = True
                    if not allow_private_networks:
                        violations.append(
                            CapabilityViolation(
                                code="CAP_EGRESS_SSRF_BLOCKED",
                                category="egress",
                                rule_id="cap_egress_metadata_endpoint",
                                field_path=field_path,
                                message="Cloud metadata endpoint reference blocked by capability contract",
                            )
                        )
            trimmed_view = view.strip()
            if (
                not urls
                and is_url_like_key(key_name)
                and (
                    trimmed_view.lower().startswith("http:")
                    or trimmed_view.lower().startswith("https:")
                )
            ):
                urls.append(trimmed_view)

            for url_str in urls:
                if url_str in checked_urls:
                    continue
                checked_urls.add(url_str)
                if url_str.lower().startswith("file:"):
                    _enforce_path_candidate(url_str, field_path, True)
                    continue

                saw_outbound_url = True
                egress_res = check_outbound_url(url_str, egress_policy)
                if not egress_res.allowed:
                    code, rule_id = _map_egress_deny_reason(egress_res.reason)
                    if (
                        egress_res.reason == "protocol_not_allowed"
                        and url_str.lower().startswith("http:")
                    ):
                        probe = check_outbound_url(url_str, ssrf_probe_policy)
                        if probe.reason in ("ssrf_blocked", "host_blocked"):
                            code, rule_id = _map_egress_deny_reason(probe.reason)
                    violations.append(
                        CapabilityViolation(
                            code=code,
                            category="egress",
                            rule_id=rule_id,
                            field_path=field_path,
                            message=(
                                "Outbound URL rejected by capability contract "
                                f"({egress_res.reason or 'blocked'})"
                            ),
                        )
                    )

        if not allow_secret_access:
            for view in views:
                sensitive_hit = _detect_embedded_sensitive_path_token(view)
                if sensitive_hit is not None:
                    violations.append(
                        CapabilityViolation(
                            code="CAP_SECRET_PATH_DENIED",
                            category="secret",
                            rule_id="cap_secret_path_detected",
                            field_path=field_path,
                            message="Reference to credential or sensitive file path denied by default",
                        )
                    )
                    break

        for vi, view in enumerate(views):
            trimmed_view = view.strip()
            lower_trimmed = trimmed_view.lower()
            if lower_trimmed.startswith("file:"):
                continue
            if lower_trimmed.startswith(("http://", "https://")):
                continue
            if (vi == 0 and (_is_path_like_key(key_name) or _looks_like_filesystem_path(view))) or (
                vi > 0 and _looks_like_filesystem_path(view)
            ):
                _enforce_path_candidate(view, field_path, False)

    walk_state = [0]

    def _walk_args(node: Any, field_path: str, key_name: str, depth: int) -> None:
        walk_state[0] += 1
        if walk_state[0] > max_nodes or depth > max_depth:
            return
        if isinstance(node, str):
            _inspect_string(node, field_path, key_name)
            return
        if isinstance(node, list):
            for idx, item in enumerate(node):
                _walk_args(item, f"{field_path}[{idx}]", key_name, depth + 1)
            return
        if isinstance(node, dict):
            for k, v in node.items():
                # Inspect dict key itself (zero-echo placeholder path).
                _inspect_string(k, f"{field_path}.<key>", "")
                _walk_args(v, f"{field_path}.{k}", k, depth + 1)

    if safe_args is not None:
        _walk_args(safe_args, "args", "", 0)

    # 5. Tainted-payload gating (includes invocation.download)
    has_download = "download" in inv
    if tainted:
        if (
            action_class == "outbound" or saw_outbound_url or has_download
        ) and not allow_tainted_outbound:
            violations.append(
                CapabilityViolation(
                    code="CAP_TAINTED_OUTBOUND_DENIED",
                    category="egress",
                    rule_id="cap_tainted_outbound_denied",
                    message="Untrusted-origin tainted payload cannot drive outbound calls without explicit opt-in",
                )
            )
        if action_class in _PRIVILEGED_ACTION_CLASSES and not allow_tainted_privileged:
            violations.append(
                CapabilityViolation(
                    code="CAP_TAINTED_PRIVILEGED_DENIED",
                    category="tool",
                    rule_id="cap_tainted_privileged_denied",
                    message=(
                        f'Untrusted-origin tainted payload cannot drive "{action_class}" '
                        "calls without explicit opt-in"
                    ),
                )
            )

    # 6. Optional download inspection integration
    if has_download:
        raw_download = inv["download"]
        checked_categories.append("download")
        if not allow_downloads:
            violations.append(
                CapabilityViolation(
                    code="CAP_DOWNLOAD_DENIED",
                    category="download",
                    rule_id="cap_downloads_not_allowed",
                    field_path="download",
                    message="Download operations are denied by capability contract",
                )
            )
        elif not _is_plain_dict(raw_download):
            violations.append(
                CapabilityViolation(
                    code="CAP_DOWNLOAD_DENIED",
                    category="download",
                    rule_id="cap_download_invalid",
                    field_path="download",
                    message="invocation.download must be a plain object",
                )
            )
        else:
            dl_res = inspect_download(raw_download, cfg.get("downloadPolicy"))
            if dl_res.verdict != "allow":
                first_rule = dl_res.rule_ids[0] if dl_res.rule_ids else "download_blocked"
                violations.append(
                    CapabilityViolation(
                        code="CAP_DOWNLOAD_DENIED",
                        category="download",
                        rule_id=f"cap_download:{first_rule}",
                        field_path="download",
                        message=f"Download rejected by policy (verdict={dl_res.verdict})",
                    )
                )

    violations.sort(key=lambda v: _PRIORITY_ORDER[v.code])

    return _make_decision(
        allowed=len(violations) == 0,
        tool_name=tool_name,
        action_class=action_class,
        tainted=tainted,
        contract_id=contract_id,
        checked_categories=checked_categories,
        violations=violations,
        timestamp=timestamp,
    )


def assert_tool_call_allowed(
    invocation: ToolCallInvocation | Mapping[str, Any],
    contract: CapabilityContract | Mapping[str, Any],
) -> CapabilityDecision:
    """Assert that a tool invocation is allowed by ``contract`` or raise :class:`CapabilityDeniedError`."""
    decision = evaluate_tool_call(invocation, contract)
    if not decision.allowed:
        raise CapabilityDeniedError(decision)
    return decision
