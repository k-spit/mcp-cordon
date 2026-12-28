"""Path confinement, symlink-safe resolution, deny globs, URI parsing, and project exclusion."""

from __future__ import annotations

import collections.abc
import dataclasses
import datetime
import decimal
import errno
import functools
import math
import os
import posixpath
import re
import stat
import types
import unicodedata
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Any, Literal, Mapping, Sequence
from urllib.parse import parse_qsl, unquote, urlsplit

from .recovery import resolve_recovery_hint
from .secrets import redact_text

PathDenyReason = Literal[
    "null_byte",
    "outside_allow_roots",
    "denied_glob",
    "excluded_project",
    "symlink_loop",
    "invalid_uri",
    "max_depth_exceeded",
    "unresolvable_path",
    "path_too_long",
]

DEFAULT_DENY_GLOBS: tuple[str, ...] = (
    "**/.env",
    "**/.env.*",
    "**/.ssh/**",
    "**/.aws/**",
    "**/.gnupg/**",
    "**/.git/config",
    "**/*.pem",
    "**/*.key",
    "**/id_rsa*",
    "**/id_ed25519*",
)

_PATH_LIKE_KEYS: frozenset[str] = frozenset(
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
        "uri",
        "uris",
        "url",
        "urls",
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
    r"(?:path|paths|file|files|dir|dirs|directory|folder|uri|uris|url|urls|root|roots|cwd|location)$",
    re.IGNORECASE,
)

_MAX_SYMLINK_DEPTH = 40
DEFAULT_MAX_INSPECT_DEPTH = 64
_MAX_URI_DECODE_PASSES = 5
DEFAULT_MAX_PATH_LENGTH = 4096

_ASCII_TRIM_RE = re.compile(r"^[\x01-\x20]+|[\x01-\x20]+$")
_URL_TAB_NEWLINE_RE = re.compile(r"[\t\r\n]")
_ASCII_CONTROL_RE = re.compile(r"[\x01-\x1f]")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_NON_FILE_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]+:")
_HIERARCHICAL_NON_FILE_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]+://")
_FILE_SCHEME_RE = re.compile(r"^file:", re.IGNORECASE)
_ENCODED_NULL_RE = re.compile(r"%(?:25)*00", re.IGNORECASE)
_ENCODED_SLASH_RE = re.compile(r"%2f|%5c|%(?:25)+(?:2f|5c|2e|00)", re.IGNORECASE)
_ENCODED_TRAVERSAL_RE = re.compile(
    r"%(?:25)*(?:2e%(?:25)*2e|2f|5c|00)|\.%(?:25)*2e|%(?:25)*2e\.", re.IGNORECASE
)
_PERCENT_ESCAPE_INVALID_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_IIS_UNICODE_ESCAPE_RE = re.compile(r"%(?:25)*u[0-9a-fA-F]{4}", re.IGNORECASE)
_DOUBLE_PERCENT_SMUGGLE_RE = re.compile(r"%%[0-9a-fA-F]{2}")
_MULTI_PERCENT_RUN_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){2,}")
_ASCII_PERCENT_RE = re.compile(r"%([0-7][0-9a-fA-F])")
_OVERLONG_HINT_RE = re.compile(r"%(?:25)*(?:c0|c1|e0%(?:25)*80)", re.IGNORECASE)
_UNICODE_DANGEROUS_NORMALIZED_RE = re.compile(r"[/\\.<>\x00-\x1f\x7f]")
_UNICODE_EXTRA_LOOKALIKE_RE = re.compile(r"[\u3002\uff61\u2215\u2216\u29f5]")
_TRAVERSAL_PATTERN_RE = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")
_ENCODED_TRAVERSAL_PATTERN_RE = re.compile(
    r"(?:^|[\\/]|%(?:25)*2f|%(?:25)*5c)%(?:25)*2e%(?:25)*2e(?:[\\/]|%(?:25)*2f|%(?:25)*5c|$)",
    re.IGNORECASE,
)
_MULTI_ENCODED_NULL_RE = re.compile(r"%(?:25)*00", re.IGNORECASE)
_REGEX_META_RE = re.compile(r"[.+^${}()|[\]\\]")


class SymlinkLoopError(OSError):
    """Raised when a symlink loop or maximum symlink chain depth is exceeded."""

    def __init__(
        self,
        message: str = "Maximum symlink depth exceeded or symlink loop detected",
    ) -> None:
        super().__init__(errno.ELOOP, message)
        self.code = "ELOOP"


@dataclass(frozen=True)
class PathPolicyOptions:
    allow_roots: Sequence[str] | None = None
    deny_globs: Sequence[str] | None = None
    use_default_deny_globs: bool = True
    case_sensitive_globs: bool = False
    exclude_projects: Sequence[str] | None = None
    base_dir: str | None = None
    max_depth: int = DEFAULT_MAX_INSPECT_DEPTH
    max_path_length: int | float = DEFAULT_MAX_PATH_LENGTH


@dataclass(frozen=True)
class PathCheckResult:
    allowed: bool
    reason: PathDenyReason | None = None
    rule_id: str | None = None
    resolved_path: str | None = None
    recovery_hint: str | None = None


@dataclass(frozen=True)
class PathViolationFinding:
    field_path: str
    reason: PathDenyReason
    rule_id: str
    recovery_hint: str | None = None


def coerce_path_policy_options(
    options: PathPolicyOptions | Mapping[str, Any] | None = None,
    *,
    allow_roots: Sequence[str] | None = None,
    deny_globs: Sequence[str] | None = None,
    use_default_deny_globs: bool | None = None,
    case_sensitive_globs: bool | None = None,
    exclude_projects: Sequence[str] | None = None,
    base_dir: str | None = None,
    max_depth: int | None = None,
    max_path_length: int | float | None = None,
) -> PathPolicyOptions:
    """Normalize PathPolicyOptions from a dataclass, dict (snake/camelCase), or kwargs."""
    if isinstance(options, PathPolicyOptions):
        base = options
    elif isinstance(options, Mapping):
        raw_allow = options.get("allow_roots", options.get("allowRoots"))
        raw_deny = options.get("deny_globs", options.get("denyGlobs"))
        raw_use_defaults = options.get(
            "use_default_deny_globs", options.get("useDefaultDenyGlobs", True)
        )
        raw_case_sens = options.get(
            "case_sensitive_globs", options.get("caseSensitiveGlobs", False)
        )
        raw_excl = options.get("exclude_projects", options.get("excludeProjects"))
        raw_base_dir = options.get("base_dir", options.get("baseDir"))
        raw_depth = options.get(
            "max_depth", options.get("maxDepth", DEFAULT_MAX_INSPECT_DEPTH)
        )
        raw_max_len = options.get(
            "max_path_length", options.get("maxPathLength", DEFAULT_MAX_PATH_LENGTH)
        )
        eff_max_len: int | float = (
            -1
            if isinstance(raw_max_len, bool)
            or not isinstance(raw_max_len, (int, float))
            else raw_max_len
        )
        base = PathPolicyOptions(
            allow_roots=tuple(raw_allow) if raw_allow is not None else None,
            deny_globs=tuple(raw_deny) if raw_deny is not None else None,
            use_default_deny_globs=bool(raw_use_defaults),
            case_sensitive_globs=bool(raw_case_sens),
            exclude_projects=tuple(raw_excl) if raw_excl is not None else None,
            base_dir=str(raw_base_dir) if raw_base_dir is not None else None,
            max_depth=int(raw_depth),
            max_path_length=eff_max_len,
        )
    elif options is None:
        base = PathPolicyOptions()
    else:
        raise TypeError("options must be a PathPolicyOptions, mapping, or None.")

    return PathPolicyOptions(
        allow_roots=allow_roots if allow_roots is not None else base.allow_roots,
        deny_globs=deny_globs if deny_globs is not None else base.deny_globs,
        use_default_deny_globs=(
            use_default_deny_globs
            if use_default_deny_globs is not None
            else base.use_default_deny_globs
        ),
        case_sensitive_globs=(
            case_sensitive_globs
            if case_sensitive_globs is not None
            else base.case_sensitive_globs
        ),
        exclude_projects=(
            exclude_projects if exclude_projects is not None else base.exclude_projects
        ),
        base_dir=base_dir if base_dir is not None else base.base_dir,
        max_depth=max_depth if max_depth is not None else base.max_depth,
        max_path_length=(
            max_path_length if max_path_length is not None else base.max_path_length
        ),
    )


def _is_path_like_key(key: str) -> bool:
    return key.lower() in _PATH_LIKE_KEYS or _PATH_KEY_SUFFIX_RE.search(key) is not None


def _to_posix_path(p: str) -> str:
    return p.replace("\\", "/")


def _trim_ascii_whitespace_and_controls(text: str) -> str:
    return _ASCII_TRIM_RE.sub("", text)


def _strip_url_tab_and_newlines(text: str) -> str:
    return _URL_TAB_NEWLINE_RE.sub("", text)


def _has_ascii_control_char(text: str) -> bool:
    return _ASCII_CONTROL_RE.search(text) is not None


def _is_windows_drive_path(value: str) -> bool:
    return _WINDOWS_DRIVE_RE.match(value) is not None


def _decode_uri_component_strict(text: str) -> str:
    """Strictly percent-decode like JS decodeURIComponent, raising ValueError on %ZZ or invalid UTF-8."""
    if _PERCENT_ESCAPE_INVALID_RE.search(text) is not None:
        raise ValueError("Malformed percent-encoding in URI")
    return unquote(text, encoding="utf-8", errors="strict")


def _decode_multi_byte_percent_runs_strict_utf8(text: str) -> str | None:
    failed = False

    def _repl(match: re.Match[str]) -> str:
        nonlocal failed
        if failed:
            return match.group(0)
        run = match.group(0)
        raw_bytes = bytes(int(run[j + 1 : j + 3], 16) for j in range(0, len(run), 3))
        try:
            return raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            failed = True
            return run

    decoded = _MULTI_PERCENT_RUN_RE.sub(_repl, text)
    if failed:
        return None
    # Decode single ASCII percent-escapes (e.g. %25 -> %) while avoiding false positives
    # on benign literal `%` followed by words like `cpu_90%capacity.txt` (%ca = 0xCA >= 0x80).
    return _ASCII_PERCENT_RE.sub(lambda m: chr(int(m.group(1), 16)), decoded)


def _has_invalid_path_percent_encoding(text: str) -> bool:
    if "%" not in text:
        return False
    if (
        _IIS_UNICODE_ESCAPE_RE.search(text) is not None
        or _DOUBLE_PERCENT_SMUGGLE_RE.search(text) is not None
    ):
        return True
    current = text
    for _ in range(_MAX_URI_DECODE_PASSES):
        decoded = _decode_multi_byte_percent_runs_strict_utf8(current)
        if decoded is None:
            return True
        if (
            "\x00" in decoded
            or _IIS_UNICODE_ESCAPE_RE.search(decoded) is not None
            or _DOUBLE_PERCENT_SMUGGLE_RE.search(decoded) is not None
        ):
            return True
        if decoded == current:
            break
        current = decoded
    return False


def _has_unicode_compatibility_spoof(text: str) -> bool:
    if _UNICODE_EXTRA_LOOKALIKE_RE.search(text) is not None:
        return True
    for ch in text:
        if ord(ch) < 0x80:
            continue
        nfkc = unicodedata.normalize("NFKC", ch)
        nfkd = unicodedata.normalize("NFKD", ch)
        if nfkc != ch or nfkd != ch:
            if (
                _UNICODE_DANGEROUS_NORMALIZED_RE.search(nfkc) is not None
                or _UNICODE_DANGEROUS_NORMALIZED_RE.search(nfkd) is not None
            ):
                return True
    return False


_FULL_MATCH_RE = re.compile(r"\A.*\Z", re.DOTALL)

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


class _LinearPathGlobPattern:
    """Linear-time O(N*M) Thompson NFA glob matcher with a `re.Pattern`-compatible API.

    Eliminates exponential backtracking on separated wildcards (e.g., `*a*a...*b`),
    anchors strictly with `\\A...\\Z`, and matches newlines cleanly inside `*`, `?`, and `**`.
    """

    __slots__ = (
        "pattern",
        "flags",
        "_case_sensitive",
        "_initial_states",
        "_accept_bit",
        "_any_self_mask",
        "_any_adv1_mask",
        "_non_slash_self_mask",
        "_qmark_mask",
        "_slash_adv1_mask",
        "_slash_adv2_mask",
        "_lit_masks",
        "_eps_steps",
        "_eps_src_mask",
    )

    def __init__(self, glob: str, case_sensitive: bool = False) -> None:
        normalized = _to_posix_path(glob)
        normalized = re.sub(r"\*{3,}", "**", normalized)
        normalized = re.sub(r"(?:\*\*/)+\*\*", "**", normalized)
        normalized = re.sub(r"(?:\*\*/)+", "**/", normalized)

        self.pattern = _build_path_glob_regex_source(normalized)
        self.flags = re.DOTALL | (0 if case_sensitive else re.IGNORECASE)
        self._case_sensitive = case_sensitive

        pat = normalized if case_sensitive else normalized.lower()
        n = len(pat)
        state = 0
        any_self_mask = 0
        any_adv1_mask = 0
        non_slash_self_mask = 0
        qmark_mask = 0
        slash_adv1_mask = 0
        slash_adv2_mask = 0
        lit_masks: dict[str, int] = {}
        eps_steps: list[tuple[int, int]] = []

        i = 0
        while i < n:
            ch = pat[i]
            if (
                ch == "/"
                and i > 0
                and i + 3 == n
                and pat[i + 1] == "*"
                and pat[i + 2] == "*"
            ):
                # Trailing `/**` after a non-root prefix matches `""` or `/...`.
                eps_steps.append((1 << state, 1 << (state + 2)))
                slash_adv1_mask |= 1 << state
                any_self_mask |= 1 << (state + 1)
                eps_steps.append((1 << (state + 1), 1 << (state + 2)))
                state += 2
                i += 3
                continue

            if ch == "*":
                if i + 1 < n and pat[i + 1] == "*":
                    if i + 2 < n and pat[i + 2] == "/":
                        # `**/` matches `""` or `.../` (including newlines).
                        eps_steps.append((1 << state, 1 << (state + 2)))
                        any_adv1_mask |= 1 << state
                        any_self_mask |= 1 << (state + 1)
                        slash_adv1_mask |= 1 << (state + 1)
                        slash_adv2_mask |= 1 << state
                        state += 2
                        i += 3
                        continue
                    # Plain `**` matches zero or more of any character.
                    any_self_mask |= 1 << state
                    eps_steps.append((1 << state, 1 << (state + 1)))
                    state += 1
                    i += 2
                    continue
                # Single `*` matches zero or more non-`/` characters (including `\n`).
                non_slash_self_mask |= 1 << state
                eps_steps.append((1 << state, 1 << (state + 1)))
                state += 1
                i += 1
                continue

            if ch == "?":
                qmark_mask |= 1 << state
                state += 1
                i += 1
                continue

            lit_masks[ch] = lit_masks.get(ch, 0) | (1 << state)
            state += 1
            i += 1

        self._accept_bit = 1 << state
        self._any_self_mask = any_self_mask
        self._any_adv1_mask = any_adv1_mask
        self._non_slash_self_mask = non_slash_self_mask
        self._qmark_mask = qmark_mask
        self._slash_adv1_mask = slash_adv1_mask
        self._slash_adv2_mask = slash_adv2_mask
        self._lit_masks = lit_masks
        self._eps_steps = tuple(eps_steps)
        eps_src = 0
        for src_bit, _ in self._eps_steps:
            eps_src |= src_bit
        self._eps_src_mask = eps_src

        init_states = 1
        if init_states & eps_src:
            for src_bit, dst_bit in self._eps_steps:
                if init_states & src_bit:
                    init_states |= dst_bit
        self._initial_states = init_states

    def _matches(self, target: str) -> bool:
        probe = target if self._case_sensitive else target.lower()
        states = self._initial_states
        any_self = self._any_self_mask
        any_adv1 = self._any_adv1_mask
        non_slash_self = self._non_slash_self_mask
        qmark = self._qmark_mask
        slash_adv1 = self._slash_adv1_mask
        slash_adv2 = self._slash_adv2_mask
        lit_masks = self._lit_masks
        eps_src = self._eps_src_mask
        eps_steps = self._eps_steps

        for ch in probe:
            nxt = (states & any_self) | ((states & any_adv1) << 1)
            if ch != "/":
                nxt |= (states & non_slash_self) | ((states & qmark) << 1)
            else:
                nxt |= ((states & slash_adv1) << 1) | ((states & slash_adv2) << 2)
            lit_m = lit_masks.get(ch)
            if lit_m:
                nxt |= (states & lit_m) << 1
            if not nxt:
                return False
            if nxt & eps_src:
                for src_bit, dst_bit in eps_steps:
                    if nxt & src_bit:
                        nxt |= dst_bit
            states = nxt

        return bool(states & self._accept_bit)

    def search(
        self, string: str, pos: int = 0, endpos: int | None = None
    ) -> re.Match[str] | None:
        end = len(string) if endpos is None else min(endpos, len(string))
        start = max(0, pos)
        target = string[start:end] if (start != 0 or end != len(string)) else string
        if not self._matches(target):
            return None
        return _FULL_MATCH_RE.match(string, start, end)

    match = search
    fullmatch = search

    def __repr__(self) -> str:
        return f"glob_to_regex({self.pattern!r}, flags={self.flags!r})"


def _build_path_glob_regex_source(normalized: str) -> str:
    parts: list[str] = [r"\A"]
    i = 0
    n = len(normalized)

    while i < n:
        ch = normalized[i]
        if ch == "*":
            if i + 1 < n and normalized[i + 1] == "*":
                if i + 2 < n and normalized[i + 2] == "/":
                    parts.append("(?:.*/)?")
                    i += 3
                    continue
                if i + 2 == n and i > 1 and normalized[i - 1] == "/":
                    if parts and parts[-1] == "/":
                        parts[-1] = "(?:/.*)?"
                    else:
                        parts.append(".*")
                    i += 2
                    continue
                parts.append(".*")
                i += 2
                continue
            parts.append("[^/]*")
            i += 1
            continue

        if ch == "?":
            parts.append("[^/]")
            i += 1
            continue

        if _REGEX_META_RE.match(ch):
            parts.append("\\" + ch)
        else:
            parts.append(ch)
        i += 1

    parts.append(r"\Z")
    return "".join(parts)


def _decode_uri_repeatedly(text: str, *, require_stable: bool = False) -> str:
    current = text
    stabilized = False
    for _ in range(_MAX_URI_DECODE_PASSES):
        decoded = _decode_uri_component_strict(current)
        if decoded == current:
            stabilized = True
            break
        current = decoded
    if not stabilized and require_stable:
        if _decode_uri_component_strict(current) != current:
            raise ValueError("URI percent-encoding depth exceeded")
    return current


@functools.lru_cache(maxsize=512)
def glob_to_regex(glob: str, case_sensitive: bool = False) -> _LinearPathGlobPattern:
    """Compile a POSIX glob pattern into a ReDoS-safe, linear-time matcher.

    Supports `**` (cross-segment), `*` (single segment), and `?` (single non-slash char),
    strictly anchored with `\\A...\\Z` and matching newlines across all wildcards.
    Case-insensitive by default for cross-platform safety on macOS/Windows.
    """
    return _LinearPathGlobPattern(glob, case_sensitive=case_sensitive)


def _parse_file_uri(
    input_str: str,
) -> tuple[Literal["not_file_uri", "ok", "error"], str]:
    """Strictly parse a `file:` URI into a local filesystem path."""
    trimmed = _trim_ascii_whitespace_and_controls(input_str)
    stripped = _strip_url_tab_and_newlines(trimmed)
    if _FILE_SCHEME_RE.match(stripped) is None:
        return ("not_file_uri", "")

    if _has_ascii_control_char(input_str):
        return ("error", "invalid_uri")

    try:
        parsed = urlsplit(trimmed)
    except ValueError:
        return ("error", "invalid_uri")

    if parsed.scheme.lower() != "file":
        return ("error", "invalid_uri")

    if parsed.query != "" or parsed.fragment != "" or "?" in trimmed or "#" in trimmed:
        return ("error", "invalid_uri")

    # Reject remote hosts, credentials, or ports (only empty netloc or localhost allowed).
    if parsed.netloc and parsed.netloc.lower() != "localhost":
        return ("error", "invalid_uri")

    if _ENCODED_SLASH_RE.search(parsed.path) is not None:
        return ("error", "invalid_uri")

    try:
        decoded_path = _decode_uri_component_strict(parsed.path)
    except (ValueError, UnicodeDecodeError):
        return ("error", "invalid_uri")

    if "\x00" in decoded_path:
        return ("error", "null_byte")

    if os.name == "nt":
        # Windows file:///C:/foo -> C:\foo
        if re.match(r"^/[A-Za-z]:/", decoded_path):
            decoded_path = decoded_path[1:]
        if not _is_windows_drive_path(decoded_path):
            return ("error", "invalid_uri")
        fs_path = decoded_path.replace("/", "\\")
    else:
        if "\\" in parsed.path or "\\" in decoded_path:
            return ("error", "invalid_uri")
        if not decoded_path.startswith("/"):
            return ("error", "invalid_uri")
        fs_path = decoded_path

    if "\x00" in fs_path:
        return ("error", "null_byte")
    return ("ok", fs_path)


def _has_non_file_uri_scheme(input_str: str) -> bool:
    normalized = _strip_url_tab_and_newlines(
        _trim_ascii_whitespace_and_controls(input_str)
    )
    if _is_windows_drive_path(normalized):
        return False
    return (
        _NON_FILE_SCHEME_RE.match(normalized) is not None
        and _FILE_SCHEME_RE.match(normalized) is None
    )


def _has_hierarchical_non_file_uri_scheme(input_str: str) -> bool:
    normalized = _strip_url_tab_and_newlines(
        _trim_ascii_whitespace_and_controls(input_str)
    )
    if _is_windows_drive_path(normalized):
        return False
    return (
        _HIERARCHICAL_NON_FILE_SCHEME_RE.match(normalized) is not None
        and _FILE_SCHEME_RE.match(normalized) is None
    )


def _join_base_dir_unnormalized(base_dir: str | None) -> str:
    """Join a relative base_dir against cwd without lexical normpath/abspath,
    preserving `<symlink>/..` segments for left-to-right symlink resolution.
    """
    if base_dir is None:
        return os.getcwd()
    if os.path.isabs(base_dir):
        return base_dir
    return os.path.join(os.getcwd(), base_dir)


def _split_abs_path(abs_path: str) -> tuple[str, list[str]]:
    if os.name == "nt":
        drive, rest = os.path.splitdrive(abs_path)
        root = drive + os.sep if drive else os.sep
        parts = [p for p in re.split(r"[\\/]+", rest) if p]
        return root, parts
    parts = [p for p in abs_path.split("/") if p]
    return "/", parts


def _split_rel_path(rel_path: str) -> list[str]:
    if os.name == "nt":
        return [p for p in re.split(r"[\\/]+", rel_path) if p]
    return [p for p in rel_path.split("/") if p]


def resolve_path_symlink_safe(
    target_path: str,
    base_dir: str | None = None,
) -> str:
    """Resolve a path left-to-right following symlinks before collapsing `..`,
    including non-existent targets and dangling symlinks, failing closed with
    SymlinkLoopError on ELOOP or depth > 40.
    """
    eff_base = _join_base_dir_unnormalized(base_dir)
    if os.path.isabs(target_path):
        resolved_root, initial_parts = _split_abs_path(target_path)
    else:
        resolved_root, base_parts = _split_abs_path(eff_base)
        initial_parts = base_parts + _split_rel_path(target_path)

    resolved_parts: list[str] = []
    pending: deque[str] = deque(initial_parts)
    symlinks_followed = 0

    while pending:
        part = pending.popleft()
        if not part or part == ".":
            continue
        if part == "..":
            if resolved_parts:
                resolved_parts.pop()
            continue

        candidate = (
            os.path.join(resolved_root, *resolved_parts, part)
            if resolved_parts
            else os.path.join(resolved_root, part)
        )
        try:
            st = os.lstat(candidate)
        except OSError as err:
            if err.errno == errno.ELOOP:
                raise SymlinkLoopError() from err
            if err.errno in (errno.ENOENT, errno.ENOTDIR, errno.ENAMETOOLONG):
                resolved_parts.append(part)
                continue
            raise

        if stat.S_ISLNK(st.st_mode):
            symlinks_followed += 1
            if symlinks_followed > _MAX_SYMLINK_DEPTH:
                raise SymlinkLoopError()
            try:
                link_target = os.readlink(candidate)
            except OSError as err:
                if err.errno == errno.ELOOP:
                    raise SymlinkLoopError() from err
                raise

            if os.path.isabs(link_target):
                new_root, link_parts = _split_abs_path(link_target)
                resolved_root = new_root
                resolved_parts = []
            else:
                link_parts = _split_rel_path(link_target)

            for lp in reversed(link_parts):
                pending.appendleft(lp)
        else:
            resolved_parts.append(part)

    return (
        os.path.join(resolved_root, *resolved_parts)
        if resolved_parts
        else resolved_root
    )


def _is_inside_root(candidate_path: str, root_path: str) -> bool:
    cand = os.path.normcase(candidate_path) if os.name == "nt" else candidate_path
    root = os.path.normcase(root_path) if os.name == "nt" else root_path
    if cand == root:
        return True
    root_with_sep = root if root.endswith(os.sep) else root + os.sep
    return cand.startswith(root_with_sep)


def _matches_excluded_project(
    path_str: str, exclude_projects: Sequence[str]
) -> str | None:
    if not exclude_projects:
        return None

    normalized_excluded = [
        p.strip().lower() for p in exclude_projects if p.strip()
    ]
    if not normalized_excluded:
        return None

    segments = [s for s in _to_posix_path(path_str).split("/") if s]
    for segment in segments:
        seg_lower = segment.lower()
        for proj in normalized_excluded:
            if seg_lower == proj or seg_lower.startswith(f"{proj}."):
                return proj
    return None


def _matches_any_glob(
    path_str: str,
    globs: Sequence[str],
    case_sensitive: bool = False,
) -> str | None:
    posix = _to_posix_path(path_str)
    with_leading_slash = posix if posix.startswith("/") else f"/{posix}"
    for glob in globs:
        regex = glob_to_regex(glob, case_sensitive)
        if regex.search(posix) is not None or regex.search(with_leading_slash) is not None:
            return glob
    return None


def check_path(
    input_path: str,
    options: PathPolicyOptions | Mapping[str, Any] | None = None,
    *,
    allow_roots: Sequence[str] | None = None,
    deny_globs: Sequence[str] | None = None,
    use_default_deny_globs: bool | None = None,
    case_sensitive_globs: bool | None = None,
    exclude_projects: Sequence[str] | None = None,
    base_dir: str | None = None,
    max_depth: int | None = None,
    max_path_length: int | float | None = None,
) -> PathCheckResult:
    """Evaluate a path or file:/non-file URI against confinement, deny globs, and excluded projects."""
    res = _check_path_core(
        input_path,
        options,
        allow_roots=allow_roots,
        deny_globs=deny_globs,
        use_default_deny_globs=use_default_deny_globs,
        case_sensitive_globs=case_sensitive_globs,
        exclude_projects=exclude_projects,
        base_dir=base_dir,
        max_depth=max_depth,
        max_path_length=max_path_length,
    )
    if not res.allowed and res.recovery_hint is None:
        return dataclasses.replace(
            res,
            recovery_hint=resolve_recovery_hint(
                category="project" if res.reason == "excluded_project" else "path",
                reason=res.reason,
                rule_id=res.rule_id,
            ),
        )
    return res


def _check_path_core(
    input_path: str,
    options: PathPolicyOptions | Mapping[str, Any] | None = None,
    *,
    allow_roots: Sequence[str] | None = None,
    deny_globs: Sequence[str] | None = None,
    use_default_deny_globs: bool | None = None,
    case_sensitive_globs: bool | None = None,
    exclude_projects: Sequence[str] | None = None,
    base_dir: str | None = None,
    max_depth: int | None = None,
    max_path_length: int | float | None = None,
) -> PathCheckResult:
    if "\x00" in input_path or _ENCODED_NULL_RE.search(input_path) is not None:
        return PathCheckResult(
            allowed=False,
            reason="null_byte",
            rule_id="path_null_byte",
        )

    opts = coerce_path_policy_options(
        options,
        allow_roots=allow_roots,
        deny_globs=deny_globs,
        use_default_deny_globs=use_default_deny_globs,
        case_sensitive_globs=case_sensitive_globs,
        exclude_projects=exclude_projects,
        base_dir=base_dir,
        max_depth=max_depth,
        max_path_length=max_path_length,
    )

    if (
        isinstance(opts.max_path_length, bool)
        or not isinstance(opts.max_path_length, (int, float))
        or not math.isfinite(opts.max_path_length)
        or opts.max_path_length < 0
        or len(input_path) > opts.max_path_length
        or len(unicodedata.normalize("NFKC", input_path)) > opts.max_path_length
    ):
        return PathCheckResult(
            allowed=False,
            reason="path_too_long",
            rule_id="path_too_long",
        )

    eff_base_dir = _join_base_dir_unnormalized(opts.base_dir)
    excl_projects = tuple(opts.exclude_projects or ())
    eff_deny_globs: list[str] = []
    if opts.use_default_deny_globs:
        eff_deny_globs.extend(DEFAULT_DENY_GLOBS)
    if opts.deny_globs:
        eff_deny_globs.extend(opts.deny_globs)

    if _has_invalid_path_percent_encoding(input_path):
        return PathCheckResult(
            allowed=False,
            reason="invalid_uri",
            rule_id="path_invalid_encoding",
        )

    if _has_unicode_compatibility_spoof(input_path):
        nfkc = unicodedata.normalize("NFKC", input_path)
        if "\x00" in nfkc:
            return PathCheckResult(
                allowed=False,
                reason="null_byte",
                rule_id="path_null_byte",
            )
        nfkc_proj = _matches_excluded_project(nfkc, excl_projects)
        if nfkc_proj is not None:
            return PathCheckResult(
                allowed=False,
                reason="excluded_project",
                rule_id=f"excluded_project:{nfkc_proj}",
            )
        nfkc_glob = _matches_any_glob(nfkc, eff_deny_globs, opts.case_sensitive_globs)
        if nfkc_glob is not None:
            return PathCheckResult(
                allowed=False,
                reason="denied_glob",
                rule_id=f"denied_glob:{nfkc_glob}",
            )
        return PathCheckResult(
            allowed=False,
            reason="invalid_uri",
            rule_id="path_unicode_compatibility",
        )

    trimmed_input = _trim_ascii_whitespace_and_controls(input_path)

    # 2. Non-file URI schemes (e.g. notes://corp/file.md or notes:/app/.env)
    if _has_non_file_uri_scheme(input_path):
        if _has_ascii_control_char(input_path):
            return PathCheckResult(
                allowed=False,
                reason="invalid_uri",
                rule_id="path_invalid_uri",
            )
        try:
            parsed_url = urlsplit(trimmed_input)
            # Trigger port/hostname validation
            _ = parsed_url.port
        except ValueError:
            return PathCheckResult(
                allowed=False,
                reason="invalid_uri",
                rule_id="path_invalid_uri",
            )

        raw_uri_path = f"{parsed_url.hostname or ''}{parsed_url.path}"
        candidate_targets: list[str] = [raw_uri_path]

        try:
            decoded_uri_path = _decode_uri_repeatedly(
                raw_uri_path, require_stable=True
            )
            candidate_targets.append(decoded_uri_path)
            candidate_targets.append(
                posixpath.normpath(_to_posix_path(decoded_uri_path))
            )

            if parsed_url.query:
                decoded_search = _decode_uri_repeatedly(
                    parsed_url.query, require_stable=True
                )
                if "\x00" in decoded_search:
                    return PathCheckResult(
                        allowed=False,
                        reason="null_byte",
                        rule_id="path_null_byte",
                    )
                candidate_targets.append(decoded_search)
                candidate_targets.append(
                    posixpath.normpath(_to_posix_path(decoded_search))
                )
                for key, val in parse_qsl(parsed_url.query, keep_blank_values=True):
                    for part in (key, val):
                        if not part:
                            continue
                        decoded_part = _decode_uri_repeatedly(
                            part, require_stable=True
                        )
                        candidate_targets.append(decoded_part)
                        candidate_targets.append(
                            posixpath.normpath(_to_posix_path(decoded_part))
                        )

            if parsed_url.fragment:
                decoded_hash = _decode_uri_repeatedly(
                    parsed_url.fragment, require_stable=True
                )
                candidate_targets.append(decoded_hash)
                candidate_targets.append(
                    posixpath.normpath(_to_posix_path(decoded_hash))
                )
        except (ValueError, UnicodeDecodeError):
            return PathCheckResult(
                allowed=False,
                reason="invalid_uri",
                rule_id="path_invalid_uri",
            )

        for candidate in candidate_targets:
            if "\x00" in candidate:
                return PathCheckResult(
                    allowed=False,
                    reason="null_byte",
                    rule_id="path_null_byte",
                )
            if _has_unicode_compatibility_spoof(candidate):
                nfkc_cand = unicodedata.normalize("NFKC", candidate)
                matched_proj = _matches_excluded_project(nfkc_cand, excl_projects)
                if matched_proj is not None:
                    return PathCheckResult(
                        allowed=False,
                        reason="excluded_project",
                        rule_id=f"excluded_project:{matched_proj}",
                    )
                matched_glob = _matches_any_glob(
                    nfkc_cand, eff_deny_globs, opts.case_sensitive_globs
                )
                if matched_glob is not None:
                    return PathCheckResult(
                        allowed=False,
                        reason="denied_glob",
                        rule_id=f"denied_glob:{matched_glob}",
                    )
                return PathCheckResult(
                    allowed=False,
                    reason="invalid_uri",
                    rule_id="path_unicode_compatibility",
                )
            matched_proj = _matches_excluded_project(candidate, excl_projects)
            if matched_proj is not None:
                return PathCheckResult(
                    allowed=False,
                    reason="excluded_project",
                    rule_id=f"excluded_project:{matched_proj}",
                )
            matched_glob = _matches_any_glob(
                candidate, eff_deny_globs, opts.case_sensitive_globs
            )
            if matched_glob is not None:
                return PathCheckResult(
                    allowed=False,
                    reason="denied_glob",
                    rule_id=f"denied_glob:{matched_glob}",
                )

        if _has_hierarchical_non_file_uri_scheme(input_path):
            return PathCheckResult(allowed=True)

        # Opaque colon strings without `://` (e.g. `notes:../../etc/passwd`,
        # `foo:bar/../../outside/secret.txt`, `ab:cd/secret.txt`) must not short-circuit
        # filesystem symlink resolution or allow_roots confinement.
        if opts.allow_roots:
            norm_uri_path = posixpath.normpath(_to_posix_path(decoded_uri_path))
            if norm_uri_path == ".." or norm_uri_path.startswith("../"):
                return PathCheckResult(
                    allowed=False,
                    reason="outside_allow_roots",
                    rule_id="path_outside_allow_roots",
                )

    # 3. Strict `file:` URI parsing
    uri_kind, uri_val = _parse_file_uri(input_path)
    if uri_kind == "error":
        reason: PathDenyReason = "null_byte" if uri_val == "null_byte" else "invalid_uri"
        return PathCheckResult(
            allowed=False,
            reason=reason,
            rule_id="path_null_byte" if reason == "null_byte" else "path_invalid_uri",
        )

    raw_fs_path = uri_val if uri_kind == "ok" else input_path
    if "\x00" in raw_fs_path:
        return PathCheckResult(
            allowed=False,
            reason="null_byte",
            rule_id="path_null_byte",
        )
    if _has_invalid_path_percent_encoding(raw_fs_path):
        return PathCheckResult(
            allowed=False,
            reason="invalid_uri",
            rule_id="path_invalid_encoding",
        )
    if _has_unicode_compatibility_spoof(raw_fs_path):
        nfkc_fs = unicodedata.normalize("NFKC", raw_fs_path)
        matched_proj = _matches_excluded_project(nfkc_fs, excl_projects)
        if matched_proj is not None:
            return PathCheckResult(
                allowed=False,
                reason="excluded_project",
                rule_id=f"excluded_project:{matched_proj}",
            )
        matched_glob = _matches_any_glob(
            nfkc_fs, eff_deny_globs, opts.case_sensitive_globs
        )
        if matched_glob is not None:
            return PathCheckResult(
                allowed=False,
                reason="denied_glob",
                rule_id=f"denied_glob:{matched_glob}",
            )
        return PathCheckResult(
            allowed=False,
            reason="invalid_uri",
            rule_id="path_unicode_compatibility",
        )

    # 3b. Single- or multi-encoded traversal/separator detection (NEVER skipped for file: URIs)
    if _ENCODED_TRAVERSAL_RE.search(raw_fs_path) is not None:
        try:
            decoded_raw = _decode_uri_repeatedly(raw_fs_path, require_stable=True)
        except (ValueError, UnicodeDecodeError):
            return PathCheckResult(
                allowed=False,
                reason="invalid_uri",
                rule_id="path_invalid_uri",
            )
        if _ENCODED_TRAVERSAL_RE.search(decoded_raw) is not None:
            return PathCheckResult(
                allowed=False,
                reason="invalid_uri",
                rule_id="path_invalid_uri",
            )
        if decoded_raw != raw_fs_path:
            decoded_check = check_path(decoded_raw, opts)
            if not decoded_check.allowed:
                return decoded_check
            posix_decoded = _to_posix_path(decoded_raw)
            if posix_decoded != decoded_raw:
                posix_check = check_path(posix_decoded, opts)
                if not posix_check.allowed:
                    return posix_check
        return PathCheckResult(
            allowed=False,
            reason="invalid_uri",
            rule_id="path_encoded_traversal",
        )

    # 3c. On POSIX, also inspect backslash-normalized form to prevent `..\outside\secret.txt` traversal.
    if os.name != "nt" and "\\" in raw_fs_path:
        posix_candidate = _to_posix_path(raw_fs_path)
        if posix_candidate != raw_fs_path:
            posix_check = check_path(posix_candidate, opts)
            if not posix_check.allowed:
                return posix_check

    # 4. Symlink-safe resolution
    normalized_lexical = (
        os.path.normpath(raw_fs_path)
        if os.path.isabs(raw_fs_path)
        else os.path.normpath(os.path.join(eff_base_dir, raw_fs_path))
    )

    try:
        resolved_path = resolve_path_symlink_safe(raw_fs_path, eff_base_dir)
    except SymlinkLoopError:
        return PathCheckResult(
            allowed=False,
            reason="symlink_loop",
            rule_id="path_symlink_loop",
        )
    except OSError as err:
        if err.errno == errno.ELOOP:
            return PathCheckResult(
                allowed=False,
                reason="symlink_loop",
                rule_id="path_symlink_loop",
            )
        return PathCheckResult(
            allowed=False,
            reason="unresolvable_path",
            rule_id="path_unresolvable",
        )

    # 5. Excluded projects check on raw, lexical, and resolved paths
    excluded_match = (
        _matches_excluded_project(raw_fs_path, excl_projects)
        or _matches_excluded_project(normalized_lexical, excl_projects)
        or _matches_excluded_project(resolved_path, excl_projects)
    )
    if excluded_match is not None:
        return PathCheckResult(
            allowed=False,
            reason="excluded_project",
            rule_id=f"excluded_project:{excluded_match}",
            resolved_path=resolved_path,
        )

    # 6. Deny globs check on raw, lexical, and resolved paths
    glob_match = (
        _matches_any_glob(raw_fs_path, eff_deny_globs, opts.case_sensitive_globs)
        or _matches_any_glob(
            normalized_lexical, eff_deny_globs, opts.case_sensitive_globs
        )
        or _matches_any_glob(resolved_path, eff_deny_globs, opts.case_sensitive_globs)
    )
    if glob_match is not None:
        return PathCheckResult(
            allowed=False,
            reason="denied_glob",
            rule_id=f"denied_glob:{glob_match}",
            resolved_path=resolved_path,
        )

    # 7. allow_roots confinement check
    if opts.allow_roots:
        resolved_roots: list[str] = []
        try:
            for root in opts.allow_roots:
                resolved_roots.append(resolve_path_symlink_safe(root, eff_base_dir))
        except SymlinkLoopError:
            return PathCheckResult(
                allowed=False,
                reason="symlink_loop",
                rule_id="path_symlink_loop",
            )
        except OSError as err:
            if err.errno == errno.ELOOP:
                return PathCheckResult(
                    allowed=False,
                    reason="symlink_loop",
                    rule_id="path_symlink_loop",
                )
            return PathCheckResult(
                allowed=False,
                reason="unresolvable_path",
                rule_id="path_unresolvable",
            )

        if not any(_is_inside_root(resolved_path, root) for root in resolved_roots):
            return PathCheckResult(
                allowed=False,
                reason="outside_allow_roots",
                rule_id="path_outside_allow_roots",
                resolved_path=resolved_path,
            )

    return PathCheckResult(allowed=True, resolved_path=resolved_path)


def _has_path_traversal_pattern(value: str) -> bool:
    trimmed = _trim_ascii_whitespace_and_controls(value)
    stripped = _strip_url_tab_and_newlines(trimmed)
    if (
        value == ".."
        or _TRAVERSAL_PATTERN_RE.search(value) is not None
        or _ENCODED_TRAVERSAL_PATTERN_RE.search(value) is not None
        or _IIS_UNICODE_ESCAPE_RE.search(value) is not None
        or _DOUBLE_PERCENT_SMUGGLE_RE.search(value) is not None
        or _OVERLONG_HINT_RE.search(value) is not None
        or "\x00" in value
        or _MULTI_ENCODED_NULL_RE.search(value) is not None
        or _FILE_SCHEME_RE.match(stripped) is not None
    ):
        return True
    if _has_unicode_compatibility_spoof(value):
        nfkc = unicodedata.normalize("NFKC", value)
        if _TRAVERSAL_PATTERN_RE.search(nfkc) is not None or "/" in nfkc or "\\" in nfkc:
            return True
    return False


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


def _iter_object_attributes(node: Any) -> list[tuple[str, Any]]:
    """Safely collect inspectable attributes from dataclasses, Pydantic models, and custom objects."""
    attrs: list[tuple[str, Any]] = []
    seen_names: set[str] = set()

    if dataclasses.is_dataclass(node) and not isinstance(node, type):
        for f in dataclasses.fields(node):
            seen_names.add(f.name)
            try:
                attrs.append((f.name, getattr(node, f.name)))
            except Exception:
                continue

    node_dict = _get_instance_dict(node)
    if node_dict is not None:
        for k, v in node_dict.items():
            if not isinstance(k, str):
                continue
            if k.startswith("__") and k.endswith("__"):
                continue
            if k in seen_names:
                continue
            seen_names.add(k)
            attrs.append((k, v))

    for cls in type(node).__mro__:
        raw_slots = cls.__dict__.get("__slots__", ())
        if isinstance(raw_slots, str):
            slot_names: Sequence[str] = (raw_slots,)
        else:
            slot_names = raw_slots
        for slot in slot_names:
            if not isinstance(slot, str) or slot in (
                "__dict__",
                "__weakref__",
                "__pydantic_fields_set__",
            ):
                continue
            if slot.startswith("__") and not slot.endswith("__"):
                cls_name = cls.__name__.lstrip("_")
                slot = f"_{cls_name}{slot}" if cls_name else slot
            if slot in seen_names:
                continue
            seen_names.add(slot)
            try:
                attrs.append((slot, getattr(node, slot)))
            except Exception:
                continue

        for name, desc in cls.__dict__.items():
            if name.startswith("_") or name in seen_names:
                continue
            if isinstance(desc, property):
                seen_names.add(name)
                try:
                    attrs.append((name, getattr(node, name)))
                except Exception:
                    continue

    # Support Pydantic-style models whose fields may live outside __dict__/__slots__.
    model_fields = getattr(type(node), "model_fields", None)
    if isinstance(model_fields, Mapping):
        for name in model_fields:
            if not isinstance(name, str) or name in seen_names:
                continue
            seen_names.add(name)
            try:
                attrs.append((name, getattr(node, name)))
            except Exception:
                continue

    model_dump_fn = _safe_get_model_dump(node)
    if callable(model_dump_fn):
        try:
            dumped = model_dump_fn()
        except Exception:
            dumped = None
        if isinstance(dumped, Mapping):
            for k, v in dumped.items():
                k_str = str(k)
                if k_str in seen_names:
                    continue
                seen_names.add(k_str)
                attrs.append((k_str, v))

    return attrs


def inspect_value_paths(
    value: Any,
    options: PathPolicyOptions | Mapping[str, Any] | None = None,
    *,
    allow_roots: Sequence[str] | None = None,
    deny_globs: Sequence[str] | None = None,
    use_default_deny_globs: bool | None = None,
    case_sensitive_globs: bool | None = None,
    exclude_projects: Sequence[str] | None = None,
    base_dir: str | None = None,
    max_depth: int | None = None,
    max_path_length: int | float | None = None,
) -> list[PathViolationFinding]:
    """Recursively inspect tool arguments for path policy violations."""
    opts = coerce_path_policy_options(
        options,
        allow_roots=allow_roots,
        deny_globs=deny_globs,
        use_default_deny_globs=use_default_deny_globs,
        case_sensitive_globs=case_sensitive_globs,
        exclude_projects=exclude_projects,
        base_dir=base_dir,
        max_depth=max_depth,
        max_path_length=max_path_length,
    )

    findings: list[PathViolationFinding] = []
    seen: set[int] = set()
    keepalive: list[Any] = []
    eff_max_depth = opts.max_depth

    def safe_field_path(raw_path: str) -> str:
        if not raw_path:
            return ""
        return redact_text(raw_path).text

    def inspect_candidate_string(text: str, field_path: str) -> None:
        result = check_path(text, opts)
        if not result.allowed and result.reason is not None and result.rule_id is not None:
            findings.append(
                PathViolationFinding(
                    field_path=safe_field_path(field_path),
                    reason=result.reason,
                    rule_id=result.rule_id,
                    recovery_hint=result.recovery_hint
                    or resolve_recovery_hint(
                        category=(
                            "project" if result.reason == "excluded_project" else "path"
                        ),
                        reason=result.reason,
                        rule_id=result.rule_id,
                    ),
                )
            )

    def walk(node: Any, field_path: str, under_path_key: bool, depth: int) -> None:
        if isinstance(node, str):
            if under_path_key or _has_path_traversal_pattern(node):
                inspect_candidate_string(node, field_path)
            return

        if isinstance(node, os.PathLike):
            try:
                path_str = os.fspath(node)
            except Exception:
                findings.append(
                    PathViolationFinding(
                        field_path=safe_field_path(field_path),
                        reason="invalid_uri",
                        rule_id="path_invalid_uri",
                        recovery_hint=resolve_recovery_hint(
                            category="path",
                            reason="invalid_uri",
                            rule_id="path_invalid_uri",
                        ),
                    )
                )
                return
            if isinstance(path_str, bytes):
                path_str = path_str.decode("utf-8", errors="replace")
            # os.PathLike objects are unconditionally filesystem paths regardless of key name.
            inspect_candidate_string(path_str, field_path)
            return

        if node is None or isinstance(
            node, (bool, int, float, complex, bytes, bytearray, memoryview)
        ):
            return
        if isinstance(node, _SKIP_OBJECT_TYPES):
            return

        is_mapping = isinstance(node, collections.abc.Mapping)
        is_seq = isinstance(node, (list, tuple, set, frozenset, collections.abc.Sequence))
        is_custom_obj = (
            not is_mapping
            and not is_seq
            and (
                (dataclasses.is_dataclass(node) and not isinstance(node, type))
                or _get_instance_dict(node) is not None
                or _safe_get_model_dump(node) is not None
                or any(
                    "__slots__" in cls.__dict__
                    or any(
                        isinstance(v, property) and not k.startswith("_")
                        for k, v in cls.__dict__.items()
                    )
                    for cls in type(node).__mro__
                )
            )
        )
        if not (is_mapping or is_seq or is_custom_obj):
            return

        if depth > eff_max_depth:
            findings.append(
                PathViolationFinding(
                    field_path=safe_field_path(field_path),
                    reason="max_depth_exceeded",
                    rule_id="path_max_depth_exceeded",
                    recovery_hint=resolve_recovery_hint(
                        category="path",
                        reason="max_depth_exceeded",
                        rule_id="path_max_depth_exceeded",
                    ),
                )
            )
            return

        node_id = id(node)
        if node_id in seen:
            return
        seen.add(node_id)
        keepalive.append(node)

        if is_seq:
            nt_fields = (
                getattr(type(node), "_fields", None)
                if isinstance(node, tuple)
                else None
            )
            if (
                isinstance(nt_fields, tuple)
                and len(nt_fields) == len(node)
                and all(isinstance(f, str) for f in nt_fields)
            ):
                for fname, item in zip(nt_fields, node):
                    child_path = f"{field_path}.{fname}" if field_path else fname
                    key_is_path_like = under_path_key or _is_path_like_key(fname)
                    walk(item, child_path, key_is_path_like, depth + 1)
                return
            for i, item in enumerate(node):
                child_path = f"{field_path}[{i}]" if field_path else f"[{i}]"
                walk(item, child_path, under_path_key, depth + 1)
            return

        if is_mapping:
            for key, val in node.items():
                key_str = str(key)
                child_path = f"{field_path}.{key_str}" if field_path else key_str
                key_is_path_like = under_path_key or _is_path_like_key(key_str)
                walk(val, child_path, key_is_path_like, depth + 1)
            return

        for attr_name, attr_val in _iter_object_attributes(node):
            child_path = f"{field_path}.{attr_name}" if field_path else attr_name
            key_is_path_like = under_path_key or _is_path_like_key(attr_name)
            walk(attr_val, child_path, key_is_path_like, depth + 1)

    walk(value, "", False, 0)
    return findings


def has_active_path_policy(
    options: PathPolicyOptions | Mapping[str, Any] | None = None,
) -> bool:
    """Return True if any path policy rule (defaults, allow_roots, deny_globs, exclude_projects) is active."""
    if options is None:
        return False
    opts = coerce_path_policy_options(options)
    return bool(
        opts.use_default_deny_globs
        or (opts.allow_roots and len(opts.allow_roots) > 0)
        or (opts.deny_globs and len(opts.deny_globs) > 0)
        or (opts.exclude_projects and len(opts.exclude_projects) > 0)
    )
