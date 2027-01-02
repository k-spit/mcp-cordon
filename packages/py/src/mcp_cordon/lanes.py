"""Fail-closed repository-lane & sink isolation policy, strict YAML/JSON loader, and git worktree/remote ancestry guard."""

from __future__ import annotations

import collections.abc
import dataclasses
import datetime
import decimal
import errno
import functools
import inspect
import json
import os
import re
import stat
import sys
import types
import unicodedata
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Literal, Mapping, Sequence
from urllib.parse import unquote, urlsplit

from .paths import SymlinkLoopError, resolve_path_symlink_safe
from .policy import MCP_CORDON_BLOCKED_CODE, tool_glob_to_regex
from .recovery import resolve_recovery_hint
from .secrets import redact_text_with_underscore_boundaries

MCP_CORDON_LANE_DENIED_EXIT_CODE = 3

LaneDenyCode = Literal[
    "LANE_POLICY_INVALID_FAIL_CLOSED",
    "LANE_ISOLATION_DENIED",
    "LANE_UNRESOLVED_FAIL_CLOSED",
]

_UNSET: Any = object()

_DEFAULT_MAX_DEPTH = 64
_MAX_URI_DECODE_PASSES = 5
_MAX_SANITIZED_PATH_LENGTH = 256
_MAX_SINK_IDENTIFIER_LENGTH = 256
_REDACTED_INVALID_SINK = "<invalid-sink>"
_MAX_URL_INSPECT_DEPTH = 3
_MAX_DELIMITED_PATH_SPANS = 2048
_MAX_GIT_METADATA_BYTES = 65_536
_MAX_GIT_CONFIG_BYTES = 262_144

_FORBIDDEN_KEYS: frozenset[str] = frozenset({"__proto__", "constructor", "prototype"})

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
        "workdir",
        "working_dir",
        "workingdir",
        "working_directory",
        "workingdirectory",
        "repo",
        "repopath",
        "repo_path",
        "repository",
        "workspace",
        "workspacepath",
        "workspace_path",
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
        "inputpath",
        "input_path",
        "outputpath",
        "output_path",
    }
)

_PATH_KEY_SUFFIX_RE = re.compile(
    r"(?:path|paths|file|files|dir|dirs|directory|folder|uri|uris|root|roots|cwd|repo|repository|workspace|location)\Z",
    re.IGNORECASE,
)

_LANE_LIKE_KEYS: frozenset[str] = frozenset(
    {"lane", "repolane", "repo_lane", "worklane", "work_lane"}
)

_RECOGNIZED_STACK_KEYS: frozenset[str] = frozenset(
    {
        "lanes",
        "repos",
        "repositories",
        "projects",
        "allowedLaneRoots",
        "deniedLaneRoots",
        "allowedLanes",
        "deniedLanes",
        "allowedRemotes",
        "deniedRemotes",
    }
)

_RECOGNIZED_POLICY_KEYS: frozenset[str] = _RECOGNIZED_STACK_KEYS | frozenset(
    {"sink", "restrictedSinks", "stackConfigPath", "requireContext"}
)

_ALLOWED_POLICY_KEYS: frozenset[str] = _RECOGNIZED_POLICY_KEYS | frozenset(
    {"version", "metadata", "description"}
)

_YAML_NUMBER_RE = re.compile(r"\A-?(?:0|[1-9]\d*)(?:\.\d+)?\Z")
_BRACKET_BRACE_RE = re.compile(r"[\[\]{}]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_ASCII_CONTROL_0_1F_RE = re.compile(r"[\x00-\x1f]")
_TAB_CR_LF_RE = re.compile(r"[\t\r\n]")
_WIN_DRIVE_ROOT_RE = re.compile(r"\A[A-Za-z]:[\\/]\Z")
_WIN_DRIVE_PREFIX_RE = re.compile(r"\A[A-Za-z]:[\\/]")
_UNC_PREFIX_RE = re.compile(r"\A\\\\[^\\]")
_ENV_SPLIT_RE = re.compile(r"[,;\n\r]+")
_NON_FILE_URI_FULL_RE = re.compile(r"\A[a-zA-Z][a-zA-Z0-9+.-]*://[^\s,;]+\Z")
_NON_FILE_URI_START_RE = re.compile(r"\A[a-zA-Z][a-zA-Z0-9+.-]*://")
_FILE_SCHEME_RE = re.compile(r"\Afile:", re.IGNORECASE)
_DOT_DOT_SEG_RE = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")
_PERCENT_INVALID_RE = re.compile(r"%(?![0-9a-fA-F]{2})")
_PERCENT_HEX_PAIR_RE = re.compile(r"%[0-9a-fA-F]{2}")
_FILE_URI_SCAN_RE = re.compile(r"\bfile:/[^\s\"'`<>)}\],;]*", re.IGNORECASE)
_UNDER_PATH_CONTINUE_RE = re.compile(
    r"[,;]|(?:[a-zA-Z][a-zA-Z0-9+.-]*://)|(?:[\s\"'`({\[)}\]=,:;@<>|&?]file:)",
    re.IGNORECASE,
)
_STANDALONE_SKIP_DELIM_RE = re.compile(r"[\s,;\"'`(){}\[\]<>@|&?=*+!#$^%]")
_STANDALONE_POSIX_MULTI_RE = re.compile(r"\A/+[^/]+/[^/]+")
_SLASH_ONLY_RE = re.compile(r"\A/+\Z")

_LEADING_DELIMITER_CHARS: frozenset[str] = frozenset("*+!#-$^%])}([{<>\"'`=,:;@|&?")
_HARD_SPLIT_CHARS: frozenset[str] = frozenset(" \t\r\n\"'`()[]{}<>,;=@|&?")
_URL_STOP_CHARS: frozenset[str] = frozenset(" \t\r\n\"'`<>)}],;")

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
        slot_names: Sequence[str] = (
            (raw_slots,) if isinstance(raw_slots, str) else raw_slots
        )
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


def _coerce_optional_fspath(value: Any) -> str | None:
    """Convert `str` or `os.PathLike` context fields into `str`, returning `'\\x00'` on undecodable bytes so callers fail closed."""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, os.PathLike):
        try:
            raw = os.fspath(value)
        except Exception:
            return "\x00"
        if isinstance(raw, str):
            return raw
        if isinstance(raw, bytes):
            try:
                return raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                return "\x00"
        return "\x00"
    return None


class YamlParseError(ValueError):
    """Raised when strict YAML configuration parsing fails."""

    def __init__(self, message: str, line: int) -> None:
        super().__init__(f"YAML parse error at line {line}: {message}")
        self.line = line


@dataclass(frozen=True)
class _ParsedYamlLine:
    line_num: int
    indent: int
    content: str


def _strip_inline_yaml_comment(raw: str, line_num: int) -> str:
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(raw)

    while i < n:
        ch = raw[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            i += 1
            continue

        if in_single:
            if ch == "'":
                if i + 1 < n and raw[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue

        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "#":
            if i == 0 or raw[i - 1] in (" ", "\t"):
                return raw[:i].rstrip()
        i += 1

    if in_single or in_double:
        raise YamlParseError("Unterminated quoted string", line_num)

    return raw.rstrip()


def _preprocess_yaml_lines(source: str) -> list[_ParsedYamlLine]:
    if "\x00" in source:
        raise YamlParseError("Null byte in YAML input", 1)

    normalized = source.replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = normalized.split("\n")
    lines: list[_ParsedYamlLine] = []
    saw_doc_end = False

    for idx, raw in enumerate(raw_lines):
        line_num = idx + 1
        indent = 0
        while indent < len(raw):
            ch = raw[indent]
            if ch == " ":
                indent += 1
            elif ch == "\t":
                raise YamlParseError(
                    "Tab indentation is not permitted in YAML", line_num
                )
            else:
                break

        stripped = _strip_inline_yaml_comment(raw[indent:], line_num)
        if not stripped:
            continue

        if indent == 0 and stripped == "---":
            if lines:
                raise YamlParseError(
                    "Multi-document YAML streams are not supported", line_num
                )
            continue

        if indent == 0 and stripped == "...":
            saw_doc_end = True
            continue

        if saw_doc_end:
            raise YamlParseError(
                "Unexpected content after document end marker", line_num
            )

        lines.append(_ParsedYamlLine(line_num=line_num, indent=indent, content=stripped))

    return lines


def _parse_double_quoted_yaml(text: str, line_num: int) -> str:
    if not text.startswith('"') or not text.endswith('"') or len(text) < 2:
        raise YamlParseError("Invalid double-quoted string", line_num)
    out: list[str] = []
    i = 1
    end = len(text) - 1
    escapes = {
        '"': '"',
        "\\": "\\",
        "/": "/",
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "b": "\b",
        "f": "\f",
    }
    while i < end:
        ch = text[i]
        if ch == "\\":
            if i + 1 >= end:
                raise YamlParseError(
                    "Unterminated escape sequence in double-quoted string", line_num
                )
            nxt = text[i + 1]
            if nxt not in escapes:
                raise YamlParseError(f"Unsupported escape sequence \\{nxt}", line_num)
            out.append(escapes[nxt])
            i += 2
        elif ch == '"':
            raise YamlParseError(
                "Unexpected trailing content after closing double quote", line_num
            )
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _parse_single_quoted_yaml(text: str, line_num: int) -> str:
    if not text.startswith("'") or not text.endswith("'") or len(text) < 2:
        raise YamlParseError("Invalid single-quoted string", line_num)
    out: list[str] = []
    i = 1
    end = len(text) - 1
    while i < end:
        ch = text[i]
        if ch == "'":
            if i + 1 < end and text[i + 1] == "'":
                out.append("'")
                i += 2
            else:
                raise YamlParseError(
                    "Unexpected trailing content after closing single quote", line_num
                )
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _split_yaml_flow_elements(inner: str, line_num: int) -> list[str]:
    trimmed = inner.strip()
    if not trimmed:
        return []

    elements: list[str] = []
    start = 0
    depth_bracket = 0
    depth_brace = 0
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(trimmed)

    while i < n:
        ch = trimmed[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            i += 1
            continue

        if in_single:
            if ch == "'":
                if i + 1 < n and trimmed[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue

        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]":
            depth_bracket -= 1
            if depth_bracket < 0:
                raise YamlParseError('Unmatched closing bracket "]"', line_num)
        elif ch == "{":
            depth_brace += 1
        elif ch == "}":
            depth_brace -= 1
            if depth_brace < 0:
                raise YamlParseError('Unmatched closing brace "}"', line_num)
        elif ch == "," and depth_bracket == 0 and depth_brace == 0:
            part = trimmed[start:i].strip()
            if not part:
                raise YamlParseError("Empty element in flow collection", line_num)
            elements.append(part)
            start = i + 1
        i += 1

    if in_single or in_double:
        raise YamlParseError(
            "Unterminated quoted string in flow collection", line_num
        )
    if depth_bracket != 0 or depth_brace != 0:
        raise YamlParseError("Unclosed bracket or brace in flow collection", line_num)

    last = trimmed[start:].strip()
    if not last:
        raise YamlParseError(
            "Trailing comma or empty element in flow collection", line_num
        )
    elements.append(last)
    return elements


def _find_yaml_mapping_colon(
    text: str, line_num: int, allow_flow_colon: bool = False
) -> int:
    in_single = False
    in_double = False
    escaped = False
    depth_bracket = 0
    depth_brace = 0
    i = 0
    n = len(text)

    while i < n:
        ch = text[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            i += 1
            continue

        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue

        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]":
            depth_bracket -= 1
            if depth_bracket < 0:
                raise YamlParseError('Unmatched closing bracket "]"', line_num)
        elif ch == "{":
            depth_brace += 1
        elif ch == "}":
            depth_brace -= 1
            if depth_brace < 0:
                raise YamlParseError('Unmatched closing brace "}"', line_num)
        elif ch == ":" and depth_bracket == 0 and depth_brace == 0:
            nxt = text[i + 1] if i + 1 < n else None
            if (
                nxt is None
                or nxt in (" ", "\t")
                or (allow_flow_colon and nxt in (",", "}"))
            ):
                return i
        i += 1

    return -1


def _parse_yaml_key(raw_key: str, line_num: int) -> str:
    trimmed = raw_key.strip()
    if not trimmed:
        raise YamlParseError("Empty mapping key", line_num)
    if trimmed == "<<":
        raise YamlParseError('YAML merge keys ("<<") are not supported', line_num)
    if trimmed[0] in ("&", "*", "!"):
        raise YamlParseError(
            "YAML anchors, aliases, and custom tags are not supported", line_num
        )
    if trimmed.startswith('"'):
        parsed_key = _parse_double_quoted_yaml(trimmed, line_num)
    elif trimmed.startswith("'"):
        parsed_key = _parse_single_quoted_yaml(trimmed, line_num)
    else:
        if _BRACKET_BRACE_RE.search(trimmed) is not None:
            raise YamlParseError(f'Invalid mapping key "{trimmed}"', line_num)
        parsed_key = trimmed
    if parsed_key in _FORBIDDEN_KEYS:
        raise YamlParseError(f'Forbidden mapping key "{parsed_key}"', line_num)
    return parsed_key


def _parse_yaml_scalar_or_flow(raw_value: str, line_num: int) -> Any:
    trimmed = raw_value.strip()
    if trimmed and trimmed[0] in ("&", "*", "!"):
        raise YamlParseError(
            "YAML anchors, aliases, and custom tags are not supported", line_num
        )
    if trimmed in ("|", ">", "|-", ">-"):
        raise YamlParseError(
            "Multiline block scalars are not supported in lane config", line_num
        )

    if trimmed.startswith('"'):
        return _parse_double_quoted_yaml(trimmed, line_num)
    if trimmed.startswith("'"):
        return _parse_single_quoted_yaml(trimmed, line_num)

    if trimmed.startswith("["):
        if not trimmed.endswith("]"):
            raise YamlParseError('Unclosed flow sequence "["', line_num)
        items = _split_yaml_flow_elements(trimmed[1:-1], line_num)
        return [_parse_yaml_scalar_or_flow(item, line_num) for item in items]

    if trimmed.startswith("{"):
        if not trimmed.endswith("}"):
            raise YamlParseError('Unclosed flow mapping "{"', line_num)
        entries = _split_yaml_flow_elements(trimmed[1:-1], line_num)
        obj: dict[str, Any] = {}
        for entry in entries:
            colon_idx = _find_yaml_mapping_colon(entry, line_num, True)
            if colon_idx == -1:
                raise YamlParseError(f'Invalid flow mapping entry "{entry}"', line_num)
            key = _parse_yaml_key(entry[:colon_idx], line_num)
            if key in obj:
                raise YamlParseError(f'Duplicate key "{key}"', line_num)
            val_raw = entry[colon_idx + 1 :].strip()
            obj[key] = (
                None
                if not val_raw
                else _parse_yaml_scalar_or_flow(val_raw, line_num)
            )
        return obj

    if _BRACKET_BRACE_RE.search(trimmed) is not None:
        raise YamlParseError(
            f'Unexpected bracket or brace in scalar "{trimmed}"', line_num
        )

    if _find_yaml_mapping_colon(trimmed, line_num) != -1:
        raise YamlParseError(f'Unexpected ":" in plain scalar "{trimmed}"', line_num)

    if trimmed in ("true", "True", "TRUE"):
        return True
    if trimmed in ("false", "False", "FALSE"):
        return False
    if trimmed in ("null", "Null", "NULL", "~"):
        return None

    if _YAML_NUMBER_RE.match(trimmed) is not None:
        if "." in trimmed:
            num_f = float(trimmed)
            if num_f == num_f and num_f not in (float("inf"), float("-inf")):
                return num_f
        else:
            return int(trimmed)

    return trimmed


def _is_yaml_sequence_line(content: str) -> bool:
    return content == "-" or content.startswith("- ")


def parse_yaml_strict(source: str) -> Any:
    """Strictly parse a YAML configuration document, failing closed on any syntax error."""
    lines = _preprocess_yaml_lines(source)
    if not lines:
        raise YamlParseError("Empty YAML document", 1)

    index = 0
    total = len(lines)

    def parse_block(min_indent: int) -> Any:
        nonlocal index
        if index >= total:
            return None
        line = lines[index]
        if line.indent < min_indent:
            return None

        block_indent = line.indent
        if _is_yaml_sequence_line(line.content):
            return parse_sequence(block_indent)

        colon_idx = _find_yaml_mapping_colon(line.content, line.line_num)
        if colon_idx != -1:
            return parse_mapping(block_indent)

        index += 1
        val = _parse_yaml_scalar_or_flow(line.content, line.line_num)
        if index < total and lines[index].indent >= block_indent:
            nxt = lines[index]
            raise YamlParseError(f'Unexpected line "{nxt.content}"', nxt.line_num)
        return val

    def parse_sequence(seq_indent: int) -> list[Any]:
        nonlocal index
        result: list[Any] = []

        while index < total:
            line = lines[index]
            if line.indent < seq_indent:
                break
            if line.indent > seq_indent:
                raise YamlParseError(
                    f"Unexpected indentation (expected {seq_indent}, got {line.indent})",
                    line.line_num,
                )
            if not _is_yaml_sequence_line(line.content):
                break

            after_dash = line.content[1:]
            rest = after_dash.strip()
            leading_spaces = len(after_dash) - len(after_dash.lstrip())
            item_start_indent = line.indent + 1 + leading_spaces
            index += 1

            if not rest:
                if index >= total or lines[index].indent <= seq_indent:
                    result.append(None)
                else:
                    result.append(parse_block(lines[index].indent))
                continue

            colon_idx = _find_yaml_mapping_colon(rest, line.line_num)
            if (
                colon_idx != -1
                and not rest.startswith("{")
                and not rest.startswith("[")
            ):
                obj: dict[str, Any] = {}
                key = _parse_yaml_key(rest[:colon_idx], line.line_num)
                val_raw = rest[colon_idx + 1 :].strip()

                if val_raw:
                    obj[key] = _parse_yaml_scalar_or_flow(val_raw, line.line_num)
                else:
                    if index < total and lines[index].indent > item_start_indent:
                        obj[key] = parse_block(lines[index].indent)
                    elif (
                        index < total
                        and lines[index].indent == item_start_indent
                        and _is_yaml_sequence_line(lines[index].content)
                    ):
                        obj[key] = parse_sequence(lines[index].indent)
                    else:
                        obj[key] = None

                while index < total:
                    next_line = lines[index]
                    if next_line.indent < item_start_indent:
                        break
                    if next_line.indent > item_start_indent:
                        raise YamlParseError(
                            f"Unexpected indentation in sequence mapping item (expected {item_start_indent}, got {next_line.indent})",
                            next_line.line_num,
                        )
                    if _is_yaml_sequence_line(next_line.content):
                        raise YamlParseError(
                            f"Unexpected sequence item inside mapping at indent {next_line.indent}",
                            next_line.line_num,
                        )
                    sub_colon = _find_yaml_mapping_colon(
                        next_line.content, next_line.line_num
                    )
                    if sub_colon == -1:
                        raise YamlParseError(
                            f'Expected mapping entry "key: value", got "{next_line.content}"',
                            next_line.line_num,
                        )
                    sub_key = _parse_yaml_key(
                        next_line.content[:sub_colon], next_line.line_num
                    )
                    if sub_key in obj:
                        raise YamlParseError(
                            f'Duplicate key "{sub_key}"', next_line.line_num
                        )
                    sub_val_raw = next_line.content[sub_colon + 1 :].strip()
                    index += 1

                    if sub_val_raw:
                        obj[sub_key] = _parse_yaml_scalar_or_flow(
                            sub_val_raw, next_line.line_num
                        )
                    else:
                        if index < total and lines[index].indent > item_start_indent:
                            obj[sub_key] = parse_block(lines[index].indent)
                        elif (
                            index < total
                            and lines[index].indent == item_start_indent
                            and _is_yaml_sequence_line(lines[index].content)
                        ):
                            obj[sub_key] = parse_sequence(lines[index].indent)
                        else:
                            obj[sub_key] = None

                result.append(obj)
                continue

            result.append(_parse_yaml_scalar_or_flow(rest, line.line_num))

        return result

    def parse_mapping(map_indent: int) -> dict[str, Any]:
        nonlocal index
        obj: dict[str, Any] = {}

        while index < total:
            line = lines[index]
            if line.indent < map_indent:
                break
            if line.indent > map_indent:
                raise YamlParseError(
                    f"Unexpected indentation (expected {map_indent}, got {line.indent})",
                    line.line_num,
                )
            if _is_yaml_sequence_line(line.content):
                break

            colon_idx = _find_yaml_mapping_colon(line.content, line.line_num)
            if colon_idx == -1:
                raise YamlParseError(
                    f'Expected mapping entry "key: value", got "{line.content}"',
                    line.line_num,
                )

            key = _parse_yaml_key(line.content[:colon_idx], line.line_num)
            if key in obj:
                raise YamlParseError(f'Duplicate key "{key}"', line.line_num)

            val_raw = line.content[colon_idx + 1 :].strip()
            index += 1

            if val_raw:
                obj[key] = _parse_yaml_scalar_or_flow(val_raw, line.line_num)
                if index < total and lines[index].indent > map_indent:
                    raise YamlParseError(
                        f'Unexpected indented content under scalar key "{key}"',
                        lines[index].line_num,
                    )
            else:
                if index < total and lines[index].indent > map_indent:
                    obj[key] = parse_block(lines[index].indent)
                elif (
                    index < total
                    and lines[index].indent == map_indent
                    and _is_yaml_sequence_line(lines[index].content)
                ):
                    obj[key] = parse_sequence(lines[index].indent)
                else:
                    obj[key] = None

        return obj

    root = parse_block(lines[0].indent)
    if index < total:
        stray = lines[index]
        raise YamlParseError(
            f'Unexpected trailing content "{stray.content}"', stray.line_num
        )
    return root


def _reject_json_constant(constant: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {constant!r} is not permitted")


def _strict_json_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in _FORBIDDEN_KEYS:
            raise ValueError(f'Forbidden JSON key "{key}"')
        if key in obj:
            raise ValueError(f'Duplicate JSON key "{key}"')
        obj[key] = val
    return obj


def parse_json_strict(source: str) -> Any:
    """Strictly parse JSON while rejecting duplicate keys, null bytes, NaN/Infinity, and forbidden keys."""
    if "\x00" in source:
        raise ValueError("Null byte in JSON input")
    return json.loads(
        source,
        object_pairs_hook=_strict_json_pairs_hook,
        parse_constant=_reject_json_constant,
    )


@dataclass(frozen=True)
class LaneIsolationPolicyOptions:
    """Configuration options for fail-closed repo-lane & sink isolation."""

    sink: str | None = None
    restricted_sinks: Sequence[str] | None = None
    denied_lane_roots: Sequence[str] | None = None
    denied_lanes: Sequence[str] | None = None
    allowed_lane_roots: Sequence[str] | None = None
    allowed_lanes: Sequence[str] | None = None
    denied_remotes: Sequence[str] | None = None
    allowed_remotes: Sequence[str] | None = None
    policy_file_path: str | None = None
    stack_config_path: str | None = None
    require_context: bool | None = None
    use_env: bool = True
    env: Mapping[str, str | None] | None = None
    base_dir: str | None = None
    home_dir: str | None = None
    case_insensitive_paths: bool | None = None
    max_depth: int = _DEFAULT_MAX_DEPTH
    tool_sink_map: Mapping[str, str] | None = None
    resolve_sink: Callable[[Mapping[str, Any]], str | None] | None = None


@dataclass(frozen=True)
class LaneCheckInput:
    """Request context evaluated by `check_lane_isolation`."""

    sink: str | None = None
    cwd: str | None = None
    repo_path: str | None = None
    lane: str | None = None
    paths: Sequence[str] | None = None
    payload: Any = _UNSET


@dataclass(frozen=True)
class LaneCheckResult:
    """Structured outcome returned by `check_lane_isolation`."""

    allowed: bool
    sink: str
    restricted_sink: bool
    code: LaneDenyCode | None = None
    reason: str | None = None
    resolved_lane: str | None = None
    matched_path: str | None = None
    evaluated_paths: tuple[str, ...] | None = None
    recovery_hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "allowed": self.allowed,
        }
        if self.code is not None:
            out["code"] = self.code
        if self.reason is not None:
            out["reason"] = self.reason
        out["sink"] = self.sink
        out["restrictedSink"] = self.restricted_sink
        if self.resolved_lane is not None:
            out["resolvedLane"] = self.resolved_lane
        if self.matched_path is not None:
            out["matchedPath"] = self.matched_path
        if self.evaluated_paths is not None:
            out["evaluatedPaths"] = list(self.evaluated_paths)
        if self.recovery_hint is not None:
            out["recoveryHint"] = self.recovery_hint
        return out


class LaneIsolationError(Exception):
    """Exception raised by `assert_lane_isolation` and `LaneGuard.wrap_sink_handler` on denial."""

    def __init__(self, result: LaneCheckResult) -> None:
        code: LaneDenyCode = result.code or "LANE_ISOLATION_DENIED"
        reason = (
            result.reason or "Blocked by fail-closed repo-lane isolation policy"
        )
        hint = result.recovery_hint or resolve_recovery_hint(
            category="lane", reason=code, rule_id=code
        )
        super().__init__(f"Blocked by mcp-cordon lane isolation ({code}): {reason}")
        self.allowed = False
        self.code: LaneDenyCode = code
        self.rpc_code: int = MCP_CORDON_BLOCKED_CODE
        self.reason: str = reason
        self.recovery_hint: str = hint
        self.sink: str = result.sink
        self.matched_path: str | None = result.matched_path
        self.result = LaneCheckResult(
            allowed=False,
            sink=result.sink,
            restricted_sink=result.restricted_sink,
            code=code,
            reason=reason,
            resolved_lane=result.resolved_lane,
            matched_path=result.matched_path,
            evaluated_paths=result.evaluated_paths,
            recovery_hint=hint,
        )


@dataclass(frozen=True)
class CanonicalizedLanePath:
    lexical_path: str
    resolved_path: str


@dataclass(frozen=True)
class CanonicalizeOutcome:
    ok: bool
    value: CanonicalizedLanePath | None = None
    code: LaneDenyCode | None = None
    reason: str | None = None


@dataclass(frozen=True)
class _MultiCanonicalizeOutcome:
    ok: bool
    values: tuple[CanonicalizedLanePath, ...] = ()
    code: LaneDenyCode | None = None
    reason: str | None = None


@dataclass(frozen=True)
class _AllowedRootEntry:
    lane: str
    resolved_root: str


@dataclass(frozen=True)
class _DeniedRootEntry:
    lexical_root: str
    resolved_root: str
    lane: str | None = None


@dataclass(frozen=True)
class _ResolvedLanePolicy:
    restricted_sinks: tuple[str, ...] | None
    denied_lanes: frozenset[str]
    allowed_lanes: frozenset[str] | None
    denied_roots: tuple[_DeniedRootEntry, ...]
    allowed_roots: tuple[_AllowedRootEntry, ...]
    denied_remotes: tuple[str, ...]
    allowed_remotes: tuple[str, ...] | None
    known_root_parents: frozenset[str]
    require_context: bool
    home_dir: str
    explicit_request_base_dir: str | None
    case_insensitive_denied: bool
    max_depth: int


@dataclass(frozen=True)
class _ExtractedCandidate:
    raw: str
    source: str
    strict: bool
    field_path: str | None = None
    base_dir_override: str | None = None
    fail_closed_reason: str | None = None


def _is_plain_record(value: Any) -> bool:
    return isinstance(value, Mapping)


def _is_hex_pair(text: str, idx: int, a: str, b: str) -> bool:
    if idx + 1 >= len(text):
        return False
    return text[idx].lower() == a and text[idx + 1].lower() == b


def _has_encoded_traversal(text: str) -> bool:
    i = text.find("%")
    n = len(text)
    while i != -1:
        start = i
        j = i + 1
        while j + 1 < n and text[j] == "2" and text[j + 1] == "5":
            j += 2
        if j + 1 < n:
            if (
                _is_hex_pair(text, j, "2", "f")
                or _is_hex_pair(text, j, "5", "c")
                or _is_hex_pair(text, j, "0", "0")
            ):
                return True
            if _is_hex_pair(text, j, "2", "e"):
                after = j + 2
                if start > 0 and text[start - 1] == ".":
                    return True
                if after < n and text[after] == ".":
                    return True
                if after < n and text[after] == "%":
                    k = after + 1
                    while k + 1 < n and text[k] == "2" and text[k + 1] == "5":
                        k += 2
                    if _is_hex_pair(text, k, "2", "e"):
                        return True
        i = text.find("%", j)
    return False


def _has_forbidden_file_uri_encoding(text: str) -> bool:
    i = text.find("%")
    n = len(text)
    while i != -1:
        j = i + 1
        while j + 1 < n and text[j] == "2" and text[j + 1] == "5":
            j += 2
        if (
            _is_hex_pair(text, j, "2", "e")
            or _is_hex_pair(text, j, "2", "f")
            or _is_hex_pair(text, j, "5", "c")
            or _is_hex_pair(text, j, "0", "0")
        ):
            return True
        i = text.find("%", j)
    return False


def _has_encoded_null_byte(text: str) -> bool:
    i = text.find("%")
    n = len(text)
    while i != -1:
        j = i + 1
        while j + 1 < n and text[j] == "2" and text[j + 1] == "5":
            j += 2
        if _is_hex_pair(text, j, "0", "0"):
            return True
        i = text.find("%", j)
    return False


def _starts_with_forbidden_encoding(text: str) -> bool:
    if len(text) < 3 or text[0] != "%":
        return False
    j = 1
    n = len(text)
    while j + 1 < n and text[j] == "2" and text[j + 1] == "5":
        j += 2
    return (
        _is_hex_pair(text, j, "2", "e")
        or _is_hex_pair(text, j, "2", "f")
        or _is_hex_pair(text, j, "5", "c")
        or _is_hex_pair(text, j, "0", "0")
    )


def _is_path_like_key(key: str) -> bool:
    return key.lower() in _PATH_LIKE_KEYS or _PATH_KEY_SUFFIX_RE.search(key) is not None


def _is_lane_like_key(key: str) -> bool:
    return key.lower() in _LANE_LIKE_KEYS


def _sanitize_path_for_output(raw: str) -> str:
    no_controls = _CONTROL_CHARS_RE.sub(" ", raw).strip()
    redacted = redact_text_with_underscore_boundaries(no_controls).text
    if len(redacted) > _MAX_SANITIZED_PATH_LENGTH:
        return f"{redacted[: _MAX_SANITIZED_PATH_LENGTH - 3]}..."
    return redacted


def _strip_trailing_separators(p: str) -> str:
    if p in ("/", "\\") or _WIN_DRIVE_ROOT_RE.match(p) is not None:
        return p
    stripped = p.rstrip("/\\")
    return stripped if stripped else "/"


def _is_windows_drive_path(value: str) -> bool:
    return _WIN_DRIVE_PREFIX_RE.match(value) is not None


def _is_unc_path(value: str) -> bool:
    return _UNC_PREFIX_RE.match(value) is not None


def _parse_env_list(value: str | None, split_colons: bool = False) -> list[str]:
    if not value:
        return []
    initial = [item.strip() for item in _ENV_SPLIT_RE.split(value) if item.strip()]
    if not split_colons:
        return initial

    out: list[str] = []
    for item in initial:
        if _is_windows_drive_path(item) or _FILE_SCHEME_RE.match(item) is not None:
            out.append(item)
            continue
        if ":" in item:
            for part in item.split(":"):
                trimmed = part.strip()
                if trimmed:
                    out.append(trimmed)
        else:
            out.append(item)
    return out


def _trim_ascii_spaces(value: str) -> str:
    start = 0
    end = len(value)
    while start < end and value[start] == " ":
        start += 1
    while end > start and value[end - 1] == " ":
        end -= 1
    return value if (start == 0 and end == len(value)) else value[start:end]


def _sanitize_sink_for_output(sink: str) -> str:
    redacted = redact_text_with_underscore_boundaries(sink).text
    return sink if redacted == sink else _REDACTED_INVALID_SINK


def _is_disallowed_sink_code_point(cp: int, ch: str) -> bool:
    if 0x21 <= cp <= 0x7E:
        return False
    if cp == 0x20:
        return False
    if cp <= 0x1F or cp == 0x7F or 0x80 <= cp <= 0x9F:
        return True
    if 0xD800 <= cp <= 0xDFFF:
        return True
    if (
        cp
        in (
            0x00A0,
            0x00AD,
            0x034F,
            0x061C,
            0x115F,
            0x1160,
            0x1680,
            0x17B4,
            0x17B5,
            0x2800,
            0x3000,
            0xFEFF,
        )
        or 0x180B <= cp <= 0x180F
        or 0x2000 <= cp <= 0x200F
        or 0x2028 <= cp <= 0x202F
        or 0x205F <= cp <= 0x206F
        or 0xFE00 <= cp <= 0xFE0F
        or 0xFFF9 <= cp <= 0xFFFB
        or 0xE0000 <= cp <= 0xE007F
        or 0xE0100 <= cp <= 0xE01EF
    ):
        return True
    return unicodedata.category(ch) in ("Cf", "Zs", "Zl", "Zp")


def _strip_disallowed_and_spaces_linear(text: str) -> str:
    changed = False
    for ch in text:
        cp = ord(ch)
        if cp == 0x20 or _is_disallowed_sink_code_point(cp, ch):
            changed = True
            break
    if not changed:
        return text
    return "".join(
        ch
        for ch in text
        if ord(ch) != 0x20 and not _is_disallowed_sink_code_point(ord(ch), ch)
    )


def _normalize_sink_for_pattern_match(raw: Any) -> str:
    if not isinstance(raw, str) or not raw:
        return ""
    stripped = _strip_disallowed_and_spaces_linear(raw)
    if not stripped:
        return ""
    nfkc = unicodedata.normalize("NFKC", stripped)
    clean = _strip_disallowed_and_spaces_linear(nfkc)
    return clean.lower()


@dataclass(frozen=True)
class _SinkInspectionResult:
    ok: bool
    sink: str = ""
    normalized: str = ""
    code: LaneDenyCode = "LANE_ISOLATION_DENIED"
    reason: str = ""
    sink_for_output: str = ""


def _inspect_sink_identifier(raw: Any) -> _SinkInspectionResult:
    if not isinstance(raw, str):
        return _SinkInspectionResult(
            ok=False,
            code="LANE_POLICY_INVALID_FAIL_CLOSED",
            reason="Target sink identifier must be a non-empty string",
            sink_for_output="",
        )
    if len(raw) > _MAX_SINK_IDENTIFIER_LENGTH:
        return _SinkInspectionResult(
            ok=False,
            code="LANE_ISOLATION_DENIED",
            reason="Target sink identifier exceeds maximum allowed length (fail-closed)",
            sink_for_output=_REDACTED_INVALID_SINK,
        )
    trimmed = _trim_ascii_spaces(raw)
    if not trimmed:
        return _SinkInspectionResult(
            ok=False,
            code="LANE_POLICY_INVALID_FAIL_CLOSED",
            reason="Target sink identifier is missing or empty",
            sink_for_output="",
        )
    for ch in trimmed:
        cp = ord(ch)
        if cp == 0x20:
            return _SinkInspectionResult(
                ok=False,
                code="LANE_ISOLATION_DENIED",
                reason="Target sink identifier contains disallowed interior whitespace (fail-closed)",
                sink_for_output=_REDACTED_INVALID_SINK,
            )
        if _is_disallowed_sink_code_point(cp, ch):
            return _SinkInspectionResult(
                ok=False,
                code="LANE_ISOLATION_DENIED",
                reason="Target sink identifier contains disallowed control, invisible, or whitespace characters (fail-closed)",
                sink_for_output=_REDACTED_INVALID_SINK,
            )
    nfkc = unicodedata.normalize("NFKC", trimmed)
    if nfkc != trimmed:
        return _SinkInspectionResult(
            ok=False,
            code="LANE_ISOLATION_DENIED",
            reason="Target sink identifier contains NFKC-mutable or confusable Unicode characters (fail-closed)",
            sink_for_output=_REDACTED_INVALID_SINK,
        )
    return _SinkInspectionResult(
        ok=True,
        sink=trimmed,
        normalized=trimmed.lower(),
    )


def _parse_env_sink_list(value: str | None) -> list[str]:
    if not value:
        return []
    out: list[str] = []
    for raw_item in _ENV_SPLIT_RE.split(value):
        if not _trim_ascii_spaces(raw_item):
            continue
        check = _inspect_sink_identifier(raw_item)
        if not check.ok:
            raise ValueError(
                f'Invalid sink pattern in "MCP_CORDON_RESTRICTED_SINKS[{len(out)}]": {check.reason}'
            )
        out.append(check.sink)
    return out


def matches_sink_pattern(sink: str, patterns: Sequence[str]) -> bool:
    if not isinstance(sink, str) or isinstance(patterns, (str, bytes)) or not isinstance(patterns, Sequence):
        return False
    normalized_sink = _normalize_sink_for_pattern_match(sink)
    if not normalized_sink:
        return False
    for raw_pattern in patterns:
        if not isinstance(raw_pattern, str):
            continue
        pattern = _normalize_sink_for_pattern_match(raw_pattern)
        if not pattern:
            continue
        if pattern == normalized_sink:
            return True
        if "*" in pattern or "?" in pattern:
            if tool_glob_to_regex(pattern).search(normalized_sink) is not None:
                return True
    return False


_matches_sink_pattern = matches_sink_pattern


def _is_inside_root(
    candidate_path: str, root_path: str, case_insensitive: bool = False
) -> bool:
    cand = _strip_trailing_separators(candidate_path)
    root = _strip_trailing_separators(root_path)
    if case_insensitive:
        cand = cand.lower()
        root = root.lower()
    if cand == root:
        return True
    root_with_sep = root if root.endswith(os.sep) else root + os.sep
    return cand.startswith(root_with_sep)


def _expand_tilde(input_path: str, home_dir: str) -> tuple[bool, str]:
    if input_path == "~":
        return (True, home_dir)
    if input_path.startswith("~/") or input_path.startswith("~\\"):
        return (True, os.path.join(home_dir, input_path[2:]))
    if input_path.startswith("~"):
        return (False, "Unsupported tilde user expansion (fail-closed)")
    return (True, input_path)


def _decode_uri_component_strict(text: str) -> str:
    if _PERCENT_INVALID_RE.search(text) is not None:
        raise ValueError("Malformed percent-encoding")
    return unquote(text, encoding="utf-8", errors="strict")


def _decode_uri_repeatedly(text: str) -> str:
    current = text
    for _ in range(_MAX_URI_DECODE_PASSES):
        decoded = _decode_uri_component_strict(current)
        if decoded == current:
            break
        current = decoded
    return current


def _parse_strict_file_uri(
    input_str: str,
) -> tuple[Literal["not_file_uri", "ok", "error"], str]:
    trimmed = input_str.strip()
    stripped = _TAB_CR_LF_RE.sub("", trimmed)
    if _FILE_SCHEME_RE.match(stripped) is None:
        return ("not_file_uri", "")
    if _ASCII_CONTROL_0_1F_RE.search(input_str) is not None:
        return ("error", "Control character in file:// URI")

    if "?" in trimmed or "#" in trimmed:
        return ("error", "Query or fragment not permitted in file:// URI")

    try:
        parsed = urlsplit(trimmed)
    except ValueError:
        return ("error", "Malformed file:// URI")

    if parsed.scheme.lower() != "file":
        return ("error", "Malformed file:// URI")
    if parsed.query != "" or parsed.fragment != "":
        return ("error", "Query or fragment not permitted in file:// URI")

    if parsed.netloc and parsed.netloc.lower() != "localhost":
        return ("error", "Remote or unsupported file:// URI host")

    raw_pathname = parsed.path
    if not raw_pathname:
        return ("error", "Malformed file:// URI")

    if _has_forbidden_file_uri_encoding(raw_pathname):
        return (
            "error",
            "Encoded dot, separator, or null byte not permitted in file:// URI",
        )

    try:
        multi_decoded = _decode_uri_repeatedly(raw_pathname)
    except (ValueError, UnicodeDecodeError):
        return ("error", "Malformed percent-encoding in file:// URI")

    if "\x00" in multi_decoded:
        return ("error", "Null byte in file:// URI")
    if _has_forbidden_file_uri_encoding(multi_decoded):
        return ("error", "Nested percent-encoding not permitted in file:// URI")

    try:
        decoded_once = _decode_uri_component_strict(raw_pathname)
    except (ValueError, UnicodeDecodeError):
        return ("error", "Malformed percent-encoding in file:// URI")

    if os.name == "nt":
        if re.match(r"\A/[A-Za-z]:/", decoded_once):
            decoded_once = decoded_once[1:]
        if not _is_windows_drive_path(decoded_once):
            return ("error", "Remote or unsupported file:// URI host")
        fs_path = decoded_once.replace("/", "\\")
    else:
        if "\\" in raw_pathname or "\\" in decoded_once:
            return ("error", "Malformed file:// URI")
        if not decoded_once.startswith("/"):
            return ("error", "Malformed file:// URI")
        fs_path = decoded_once

    if "\x00" in fs_path:
        return ("error", "Null byte in resolved file:// URI")
    if _has_encoded_traversal(fs_path):
        return ("error", "Percent-encoded traversal sequence in resolved file:// URI")

    return ("ok", fs_path)


def _is_non_file_uri(text: str) -> bool:
    trimmed = text.strip()
    if _is_windows_drive_path(trimmed):
        return False
    return (
        _NON_FILE_URI_FULL_RE.match(trimmed) is not None
        and _FILE_SCHEME_RE.match(trimmed) is None
    )


def _starts_with_non_file_uri_scheme(text: str) -> bool:
    trimmed = text.strip()
    if _is_windows_drive_path(trimmed):
        return False
    return (
        _NON_FILE_URI_START_RE.match(trimmed) is not None
        and _FILE_SCHEME_RE.match(trimmed) is None
    )


def _has_dot_dot_segment(value: str) -> bool:
    return _DOT_DOT_SEG_RE.search(value) is not None


def _normalize_single_leading_slash_posix(p: str) -> str:
    """Match Node path.posix.normalize behavior (collapses leading // to /)."""
    norm = os.path.normpath(p)
    if os.sep == "/" and norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return norm


def _canonicalize_single_fs_path(
    fs_path: str,
    *,
    base_dir: str | None = None,
    home_dir: str | None = None,
) -> CanonicalizeOutcome:
    if "\x00" in fs_path:
        return CanonicalizeOutcome(
            ok=False,
            code="LANE_ISOLATION_DENIED",
            reason="Null byte detected in path",
        )

    effective_home = home_dir if home_dir is not None else os.path.expanduser("~")
    ok_tilde, tilde_res = _expand_tilde(fs_path, effective_home)
    if not ok_tilde:
        return CanonicalizeOutcome(
            ok=False,
            code="LANE_ISOLATION_DENIED",
            reason=tilde_res,
        )
    expanded_fs_path = tilde_res

    resolved_base_dir: str | None = None
    if os.path.isabs(expanded_fs_path):
        lexical_path = _strip_trailing_separators(
            _normalize_single_leading_slash_posix(expanded_fs_path)
        )
    else:
        if not base_dir:
            return CanonicalizeOutcome(
                ok=False,
                code="LANE_UNRESOLVED_FAIL_CLOSED",
                reason="Relative path provided without verifiable absolute cwd/baseDir context",
            )
        ok_base, base_res = _expand_tilde(base_dir, effective_home)
        if not ok_base:
            return CanonicalizeOutcome(
                ok=False,
                code="LANE_ISOLATION_DENIED",
                reason=base_res,
            )
        if not os.path.isabs(base_res):
            return CanonicalizeOutcome(
                ok=False,
                code="LANE_UNRESOLVED_FAIL_CLOSED",
                reason="Relative baseDir cannot anchor relative paths safely (explicit absolute baseDir required)",
            )
        resolved_base_dir = _strip_trailing_separators(base_res)
        lexical_path = _strip_trailing_separators(
            _normalize_single_leading_slash_posix(
                os.path.join(resolved_base_dir, expanded_fs_path)
            )
        )

    try:
        raw_resolved = resolve_path_symlink_safe(expanded_fs_path, resolved_base_dir)
        resolved_path = _strip_trailing_separators(raw_resolved)
        return CanonicalizeOutcome(
            ok=True,
            value=CanonicalizedLanePath(
                lexical_path=lexical_path,
                resolved_path=resolved_path,
            ),
        )
    except SymlinkLoopError:
        return CanonicalizeOutcome(
            ok=False,
            code="LANE_ISOLATION_DENIED",
            reason="Symlink loop or maximum symlink depth exceeded",
        )
    except OSError as err:
        if getattr(err, "errno", None) == getattr(os, "ELOOP", 40):
            return CanonicalizeOutcome(
                ok=False,
                code="LANE_ISOLATION_DENIED",
                reason="Symlink loop or maximum symlink depth exceeded",
            )
        return CanonicalizeOutcome(
            ok=False,
            code="LANE_ISOLATION_DENIED",
            reason="Failed to canonicalize path safely",
        )
    except Exception:
        return CanonicalizeOutcome(
            ok=False,
            code="LANE_ISOLATION_DENIED",
            reason="Failed to canonicalize path safely",
        )


def _canonicalize_lane_path_variants(
    input_path: Any,
    *,
    base_dir: str | None = None,
    home_dir: str | None = None,
    denied_roots: Sequence[_DeniedRootEntry] = (),
    case_insensitive_denied: bool = False,
) -> _MultiCanonicalizeOutcome:
    if not isinstance(input_path, str) or not input_path.strip():
        return _MultiCanonicalizeOutcome(
            ok=False,
            code="LANE_UNRESOLVED_FAIL_CLOSED",
            reason="Empty path cannot be resolved to an allowed lane",
        )

    if "\x00" in input_path or _has_encoded_null_byte(input_path):
        return _MultiCanonicalizeOutcome(
            ok=False,
            code="LANE_ISOLATION_DENIED",
            reason="Null byte detected in path",
        )

    trimmed = input_path.strip()
    uri_kind, uri_val = _parse_strict_file_uri(trimmed)
    if uri_kind == "error":
        return _MultiCanonicalizeOutcome(
            ok=False,
            code="LANE_ISOLATION_DENIED",
            reason=uri_val,
        )

    base_fs_path = uri_val if uri_kind == "ok" else trimmed
    fs_variants: list[str] = [base_fs_path]

    if _has_encoded_traversal(base_fs_path):
        try:
            decoded = _decode_uri_repeatedly(base_fs_path)
        except Exception:
            return _MultiCanonicalizeOutcome(
                ok=False,
                code="LANE_ISOLATION_DENIED",
                reason="Malformed percent-encoding in path",
            )
        if "\x00" in decoded or _has_encoded_traversal(decoded):
            return _MultiCanonicalizeOutcome(
                ok=False,
                code="LANE_ISOLATION_DENIED",
                reason="Malformed or nested percent-encoded path traversal",
            )
        if decoded != base_fs_path:
            fs_variants.append(decoded)

    if os.sep == "/":
        expanded_variants: list[str] = []
        for variant in fs_variants:
            if _is_windows_drive_path(variant) or _is_unc_path(variant):
                raw_shadow = (
                    variant[2:].replace("\\", "/")
                    if _is_windows_drive_path(variant)
                    else variant.replace("\\", "/")
                )
                posix_shadow = _strip_trailing_separators(
                    _normalize_single_leading_slash_posix(raw_shadow)
                )
                hits_denied = any(
                    _is_inside_root(posix_shadow, d.resolved_root, case_insensitive_denied)
                    or _is_inside_root(posix_shadow, d.lexical_root, case_insensitive_denied)
                    for d in denied_roots
                )
                return _MultiCanonicalizeOutcome(
                    ok=False,
                    code=(
                        "LANE_ISOLATION_DENIED"
                        if hits_denied
                        else "LANE_UNRESOLVED_FAIL_CLOSED"
                    ),
                    reason=(
                        "Cross-platform Windows/UNC path references a denied lane root"
                        if hits_denied
                        else "Windows drive or UNC path cannot be resolved into a POSIX allowed lane (fail-closed)"
                    ),
                )

            expanded_variants.append(variant)
            if "\\ " in variant:
                unescaped_spaces = variant.replace("\\ ", " ")
                if unescaped_spaces != variant:
                    expanded_variants.append(unescaped_spaces)
                    if "\\" in unescaped_spaces:
                        unescaped_slash = unescaped_spaces.replace("\\", "/")
                        if unescaped_slash != unescaped_spaces:
                            expanded_variants.append(unescaped_slash)
            elif "\\" in variant:
                slash_normalized = variant.replace("\\", "/")
                if slash_normalized != variant:
                    expanded_variants.append(slash_normalized)

        fs_variants = expanded_variants

    results: list[CanonicalizedLanePath] = []
    for variant in fs_variants:
        res = _canonicalize_single_fs_path(
            variant, base_dir=base_dir, home_dir=home_dir
        )
        if not res.ok or res.value is None:
            return _MultiCanonicalizeOutcome(
                ok=False, code=res.code, reason=res.reason
            )
        results.append(res.value)

    return _MultiCanonicalizeOutcome(ok=True, values=tuple(results))


def canonicalize_lane_path(
    input_path: str,
    options: Mapping[str, Any] | None = None,
    *,
    base_dir: str | None = None,
    home_dir: str | None = None,
) -> CanonicalizeOutcome:
    """Canonicalize a candidate path securely with component-by-component symlink resolution."""
    eff_base = base_dir
    eff_home = home_dir
    if isinstance(options, Mapping):
        if eff_base is None:
            raw_b = options.get("base_dir", options.get("baseDir"))
            if isinstance(raw_b, str):
                eff_base = raw_b
        if eff_home is None:
            raw_h = options.get("home_dir", options.get("homeDir"))
            if isinstance(raw_h, str):
                eff_home = raw_h

    multi = _canonicalize_lane_path_variants(
        input_path, base_dir=eff_base, home_dir=eff_home
    )
    if not multi.ok or not multi.values:
        return CanonicalizeOutcome(ok=False, code=multi.code, reason=multi.reason)
    return CanonicalizeOutcome(ok=True, value=multi.values[-1])


def load_lane_policy_file(file_path: str) -> dict[str, Any]:
    """Load and parse a JSON or YAML lane policy / `stack.yaml` configuration file strictly."""
    try:
        st = os.stat(file_path)
    except OSError as err:
        code = getattr(err, "strerror", None) or str(err)
        raise ValueError(f'Unable to read lane config "{file_path}" ({code})') from err

    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f'Lane config path "{file_path}" is not a regular file')

    try:
        with open(file_path, encoding="utf-8") as fh:
            raw = fh.read()
    except OSError as err:
        code = getattr(err, "strerror", None) or str(err)
        raise ValueError(f'Failed reading lane config "{file_path}" ({code})') from err
    except UnicodeDecodeError as err:
        raise ValueError(f'Invalid UTF-8 in lane config "{file_path}"') from err

    trimmed = raw.strip()
    if not trimmed:
        raise ValueError(f'Lane config "{file_path}" is empty')

    lower = file_path.lower()
    if lower.endswith(".yaml") or lower.endswith(".yml"):
        try:
            parsed = parse_yaml_strict(raw)
        except Exception as err:
            raise ValueError(f'Invalid YAML in "{file_path}": {err}') from err
    elif lower.endswith(".json") or trimmed.startswith("{"):
        try:
            parsed = parse_json_strict(trimmed)
        except Exception as err:
            raise ValueError(f'Invalid JSON in "{file_path}": {err}') from err
    else:
        try:
            parsed = parse_yaml_strict(raw)
        except Exception as err:
            raise ValueError(f'Invalid YAML in "{file_path}": {err}') from err

    if not isinstance(parsed, dict):
        raise ValueError(
            f'Lane config "{file_path}" must decode to a top-level mapping/object'
        )
    return parsed


# Alias matching prompt/TS shorthand
load_lane_policy = load_lane_policy_file


def _validate_sink_pattern_array(value: Any, field_name: str) -> list[str]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise ValueError(f'Expected "{field_name}" to be an array of strings')
    out: list[str] = []
    for idx, item in enumerate(value):
        check = _inspect_sink_identifier(item)
        if not check.ok:
            raise ValueError(
                f'Invalid sink pattern in "{field_name}[{idx}]": {check.reason}'
            )
        out.append(check.sink)
    return out


def _validate_string_array(
    value: Any, field_name: str, allow_null_bytes: bool = False
) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise ValueError(f'Expected "{field_name}" to be an array of strings')
    out: list[str] = []
    for idx, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            raise ValueError(
                f'Expected "{field_name}[{idx}]" to be a non-empty string'
            )
        if not allow_null_bytes and "\x00" in item:
            raise ValueError(f'Null byte not allowed in "{field_name}[{idx}]"')
        out.append(item.strip())
    return out


def _extract_root_path_from_repo_entry(entry: Any, label: str) -> str:
    if isinstance(entry, str):
        if not entry.strip() or "\x00" in entry:
            raise ValueError(f"Invalid root path in {label}")
        return entry.strip()
    if not _is_plain_record(entry):
        raise ValueError(f"Expected string or object in {label}")
    candidate = entry.get("path")
    if candidate is None:
        candidate = entry.get("root")
    if candidate is None:
        candidate = entry.get("dir")
    if not isinstance(candidate, str) or not candidate.strip() or "\x00" in candidate:
        raise ValueError(f'Missing or invalid "path"/"root"/"dir" in {label}')
    return candidate.strip()


@dataclass(frozen=True)
class _ParsedRepoEntry:
    path: str
    lane: str | None
    remotes: tuple[str, ...]
    explicitly_denied: bool
    explicitly_allowed: bool


@dataclass(frozen=True)
class _ParsedLaneDef:
    name: str
    roots: tuple[str, ...]
    remotes: tuple[str, ...]
    explicitly_denied: bool


@dataclass(frozen=True)
class _ParsedConfigDoc:
    sink: str | None
    restricted_sinks: tuple[str, ...] | None
    denied_lanes: tuple[str, ...]
    allowed_lanes: tuple[str, ...] | None
    denied_lane_roots: tuple[str, ...]
    allowed_lane_roots: tuple[tuple[str, str], ...]
    denied_remotes: tuple[str, ...]
    allowed_remotes: tuple[str, ...] | None
    lane_definitions: tuple[_ParsedLaneDef, ...]
    repos: tuple[_ParsedRepoEntry, ...]
    stack_config_path: str | None
    require_context: bool | None


def _parse_repo_collection(raw: Any, field_name: str) -> list[_ParsedRepoEntry]:
    if raw is None:
        return []
    entries: list[tuple[Any, str]] = []
    if isinstance(raw, list):
        for idx, val in enumerate(raw):
            entries.append((val, f"{field_name}[{idx}]"))
    elif _is_plain_record(raw):
        for key, val in raw.items():
            entries.append((val, f"{field_name}.{key}"))
    else:
        raise ValueError(f'Expected "{field_name}" to be an array or object')

    out: list[_ParsedRepoEntry] = []
    for item, label in entries:
        if not _is_plain_record(item):
            raise ValueError(f"Expected object entry at {label}")
        repo_path = _extract_root_path_from_repo_entry(item, label)
        lane: str | None = None
        if "lane" in item:
            raw_lane = item["lane"]
            if not isinstance(raw_lane, str) or not raw_lane.strip():
                raise ValueError(f'Invalid "lane" in {label}')
            lane = raw_lane.strip().lower()

        remotes: list[str] = []
        if "remote" in item:
            raw_rem = item["remote"]
            if not isinstance(raw_rem, str) or not raw_rem.strip() or "\x00" in raw_rem:
                raise ValueError(f'Invalid "remote" in {label}')
            remotes.append(raw_rem.strip())
        if "remotes" in item and item["remotes"] is not None:
            remotes.extend(_validate_string_array(item["remotes"], f"{label}.remotes"))

        for bool_key in (
            "denied",
            "restricted",
            "isolated",
            "allowed",
            "allowRestrictedSinks",
        ):
            if bool_key in item:
                if not isinstance(item[bool_key], bool):
                    raise ValueError(f'Expected boolean for "{label}.{bool_key}"')

        explicitly_denied = (
            item.get("denied") is True
            or item.get("restricted") is True
            or item.get("isolated") is True
            or item.get("allowed") is False
            or item.get("allowRestrictedSinks") is False
        )
        explicitly_allowed = not explicitly_denied and (
            item.get("allowed") is True or item.get("allowRestrictedSinks") is True
        )

        out.append(
            _ParsedRepoEntry(
                path=repo_path,
                lane=lane,
                remotes=tuple(remotes),
                explicitly_denied=explicitly_denied,
                explicitly_allowed=explicitly_allowed,
            )
        )
    return out


def _parse_lane_config_document(
    doc: Mapping[str, Any], mode: Literal["policy", "stack"]
) -> _ParsedConfigDoc:
    keys = list(doc.keys())

    if mode == "policy":
        for k in keys:
            if k not in _ALLOWED_POLICY_KEYS:
                raise ValueError(f'Unrecognized key "{k}" in lane policy config')

    recognized = _RECOGNIZED_POLICY_KEYS if mode == "policy" else _RECOGNIZED_STACK_KEYS
    if not any(k in recognized for k in keys):
        raise ValueError(
            f"Config does not contain any recognized {mode} fields (expected e.g. lanes, repos, allowedLaneRoots, deniedLaneRoots)"
        )

    sink: str | None = None
    if mode == "policy" and "sink" in doc:
        sink_check = _inspect_sink_identifier(doc["sink"])
        if not sink_check.ok:
            raise ValueError(f'Invalid "sink" in policy config: {sink_check.reason}')
        sink = sink_check.sink

    restricted_sinks: tuple[str, ...] | None = None
    if mode == "policy" and "restrictedSinks" in doc:
        validated_sinks = _validate_sink_pattern_array(
            doc["restrictedSinks"], "restrictedSinks"
        )
        if not validated_sinks:
            raise ValueError(
                'Explicit "restrictedSinks" array must not be empty (fail-closed)'
            )
        restricted_sinks = tuple(validated_sinks)

    denied_lanes = tuple(
        l.lower() for l in _validate_string_array(doc.get("deniedLanes"), "deniedLanes")
    )

    allowed_lanes: tuple[str, ...] | None = None
    if "allowedLanes" in doc:
        allowed_lanes = tuple(
            l.lower()
            for l in _validate_string_array(doc["allowedLanes"], "allowedLanes")
        )

    denied_lane_roots = tuple(
        _validate_string_array(doc.get("deniedLaneRoots"), "deniedLaneRoots")
    )
    allowed_lane_roots = tuple(
        ("allowed", root)
        for root in _validate_string_array(
            doc.get("allowedLaneRoots"), "allowedLaneRoots"
        )
    )
    denied_remotes = tuple(
        _validate_string_array(doc.get("deniedRemotes"), "deniedRemotes")
    )
    allowed_remotes: tuple[str, ...] | None = None
    if "allowedRemotes" in doc:
        allowed_remotes = tuple(
            _validate_string_array(doc["allowedRemotes"], "allowedRemotes")
        )

    stack_config_path: str | None = None
    if mode == "policy" and "stackConfigPath" in doc:
        raw_stack = doc["stackConfigPath"]
        if not isinstance(raw_stack, str) or not raw_stack.strip():
            raise ValueError('Expected "stackConfigPath" to be a non-empty string')
        stack_config_path = raw_stack.strip()

    require_context: bool | None = None
    if mode == "policy" and "requireContext" in doc:
        if not isinstance(doc["requireContext"], bool):
            raise ValueError('Expected "requireContext" to be a boolean')
        require_context = doc["requireContext"]

    lane_definitions: list[_ParsedLaneDef] = []
    raw_doc_lanes = doc.get("lanes")
    if raw_doc_lanes is not None:
        raw_lanes: list[tuple[str, Any, str]] = []
        if isinstance(raw_doc_lanes, list):
            for idx, entry in enumerate(raw_doc_lanes):
                if not _is_plain_record(entry):
                    raise ValueError(f"Expected object at lanes[{idx}]")
                lane_name = entry.get("name", entry.get("id"))
                if not isinstance(lane_name, str) or not lane_name.strip():
                    raise ValueError(f'Expected non-empty "name" at lanes[{idx}]')
                raw_lanes.append(
                    (lane_name.strip().lower(), entry, f"lanes[{idx}]")
                )
        elif _is_plain_record(raw_doc_lanes):
            for name, val in raw_doc_lanes.items():
                if not isinstance(name, str) or not name.strip():
                    raise ValueError('Empty lane name in "lanes"')
                raw_lanes.append((name.strip().lower(), val, f"lanes.{name}"))
        else:
            raise ValueError('Expected "lanes" to be an object or array')

        for name, value, label in raw_lanes:
            if isinstance(value, str):
                if not value.strip() or "\x00" in value:
                    raise ValueError(f"Invalid root path in {label}")
                lane_definitions.append(
                    _ParsedLaneDef(
                        name=name,
                        roots=(value.strip(),),
                        remotes=(),
                        explicitly_denied=False,
                    )
                )
                continue
            if isinstance(value, list):
                roots_arr = _validate_string_array(value, label)
                lane_definitions.append(
                    _ParsedLaneDef(
                        name=name,
                        roots=tuple(roots_arr),
                        remotes=(),
                        explicitly_denied=False,
                    )
                )
                continue
            if not _is_plain_record(value):
                raise ValueError(f"Expected string, array, or object at {label}")

            roots: list[str] = []
            if "root" in value:
                vr = value["root"]
                if not isinstance(vr, str) or not vr.strip() or "\x00" in vr:
                    raise ValueError(f'Invalid "root" at {label}')
                roots.append(vr.strip())
            if "path" in value:
                vp = value["path"]
                if not isinstance(vp, str) or not vp.strip() or "\x00" in vp:
                    raise ValueError(f'Invalid "path" at {label}')
                roots.append(vp.strip())
            if "roots" in value and value["roots"] is not None:
                roots.extend(_validate_string_array(value["roots"], f"{label}.roots"))
            if "paths" in value and value["paths"] is not None:
                roots.extend(_validate_string_array(value["paths"], f"{label}.paths"))

            for repo_key in ("repos", "repositories"):
                repo_list = value.get(repo_key)
                if repo_list is not None:
                    if isinstance(repo_list, list):
                        for r_idx, r_val in enumerate(repo_list):
                            roots.append(
                                _extract_root_path_from_repo_entry(
                                    r_val, f"{label}.{repo_key}[{r_idx}]"
                                )
                            )
                    elif _is_plain_record(repo_list):
                        for r_key, r_val in repo_list.items():
                            roots.append(
                                _extract_root_path_from_repo_entry(
                                    r_val, f"{label}.{repo_key}.{r_key}"
                                )
                            )
                    else:
                        raise ValueError(
                            f"Expected array or object at {label}.{repo_key}"
                        )

            remotes: list[str] = []
            if "remote" in value:
                vrem = value["remote"]
                if not isinstance(vrem, str) or not vrem.strip() or "\x00" in vrem:
                    raise ValueError(f'Invalid "remote" at {label}')
                remotes.append(vrem.strip())
            if "remotes" in value and value["remotes"] is not None:
                remotes.extend(
                    _validate_string_array(value["remotes"], f"{label}.remotes")
                )

            for bool_key in (
                "denied",
                "restricted",
                "isolated",
                "allowed",
                "allowRestrictedSinks",
            ):
                if bool_key in value:
                    if not isinstance(value[bool_key], bool):
                        raise ValueError(f'Expected boolean for "{label}.{bool_key}"')

            explicitly_denied = (
                value.get("denied") is True
                or value.get("restricted") is True
                or value.get("isolated") is True
                or value.get("allowed") is False
                or value.get("allowRestrictedSinks") is False
            )

            lane_definitions.append(
                _ParsedLaneDef(
                    name=name,
                    roots=tuple(roots),
                    remotes=tuple(remotes),
                    explicitly_denied=explicitly_denied,
                )
            )

    repos = (
        *_parse_repo_collection(doc.get("repos"), "repos"),
        *_parse_repo_collection(doc.get("repositories"), "repositories"),
        *_parse_repo_collection(doc.get("projects"), "projects"),
    )

    return _ParsedConfigDoc(
        sink=sink,
        restricted_sinks=restricted_sinks,
        denied_lanes=denied_lanes,
        allowed_lanes=allowed_lanes,
        denied_lane_roots=denied_lane_roots,
        allowed_lane_roots=allowed_lane_roots,
        denied_remotes=denied_remotes,
        allowed_remotes=allowed_remotes,
        lane_definitions=tuple(lane_definitions),
        repos=repos,
        stack_config_path=stack_config_path,
        require_context=require_context,
    )


def _canonicalize_config_root(
    root: str, config_base_dir: str, home_dir: str
) -> CanonicalizedLanePath:
    res = canonicalize_lane_path(root, base_dir=config_base_dir, home_dir=home_dir)
    if not res.ok or res.value is None:
        raise ValueError(
            f'Invalid configured root "{_sanitize_path_for_output(root)}": {res.reason}'
        )
    return res.value


def _pick_field(
    mapping: Mapping[str, Any], snake_key: str, camel_key: str, default: Any = None
) -> Any:
    if snake_key in mapping:
        return mapping[snake_key]
    if camel_key in mapping:
        return mapping[camel_key]
    return default


def coerce_lane_isolation_policy_options(
    options: LaneIsolationPolicyOptions | Mapping[str, Any] | None,
) -> LaneIsolationPolicyOptions:
    """Coerce a dataclass or snake/camelCase mapping into `LaneIsolationPolicyOptions`."""
    if options is None:
        return LaneIsolationPolicyOptions()
    if isinstance(options, LaneIsolationPolicyOptions):
        return options
    if not isinstance(options, Mapping):
        raise TypeError(
            "lane policy options must be a LaneIsolationPolicyOptions, mapping, or None"
        )

    raw_use_env = _pick_field(options, "use_env", "useEnv", True)
    raw_max_depth = _pick_field(options, "max_depth", "maxDepth", _DEFAULT_MAX_DEPTH)
    raw_tool_map = _pick_field(options, "tool_sink_map", "toolSinkMap", None)

    return LaneIsolationPolicyOptions(
        sink=_pick_field(options, "sink", "sink", None),
        restricted_sinks=_pick_field(
            options, "restricted_sinks", "restrictedSinks", None
        ),
        denied_lane_roots=_pick_field(
            options, "denied_lane_roots", "deniedLaneRoots", None
        ),
        denied_lanes=_pick_field(options, "denied_lanes", "deniedLanes", None),
        allowed_lane_roots=_pick_field(
            options, "allowed_lane_roots", "allowedLaneRoots", None
        ),
        allowed_lanes=_pick_field(options, "allowed_lanes", "allowedLanes", None),
        denied_remotes=_pick_field(options, "denied_remotes", "deniedRemotes", None),
        allowed_remotes=_pick_field(
            options, "allowed_remotes", "allowedRemotes", None
        ),
        policy_file_path=_pick_field(
            options, "policy_file_path", "policyFilePath", None
        ),
        stack_config_path=_pick_field(
            options, "stack_config_path", "stackConfigPath", None
        ),
        require_context=_pick_field(
            options, "require_context", "requireContext", None
        ),
        use_env=True if raw_use_env is None else bool(raw_use_env),
        env=_pick_field(options, "env", "env", None),
        base_dir=_pick_field(options, "base_dir", "baseDir", None),
        home_dir=_pick_field(options, "home_dir", "homeDir", None),
        case_insensitive_paths=_pick_field(
            options, "case_insensitive_paths", "caseInsensitivePaths", None
        ),
        max_depth=_DEFAULT_MAX_DEPTH if raw_max_depth is None else raw_max_depth,
        tool_sink_map=dict(raw_tool_map) if isinstance(raw_tool_map, Mapping) else raw_tool_map,
        resolve_sink=_pick_field(options, "resolve_sink", "resolveSink", None),
    )


def coerce_lane_check_input(
    input_val: LaneCheckInput | Mapping[str, Any] | None,
) -> LaneCheckInput:
    """Coerce a dataclass or snake/camelCase mapping into `LaneCheckInput`."""
    if input_val is None:
        return LaneCheckInput()
    if isinstance(input_val, LaneCheckInput):
        raw_cwd = input_val.cwd
        coerced_cwd = (
            _coerce_optional_fspath(raw_cwd)
            if isinstance(raw_cwd, os.PathLike)
            else raw_cwd
        )
        raw_repo = input_val.repo_path
        coerced_repo = (
            _coerce_optional_fspath(raw_repo)
            if isinstance(raw_repo, os.PathLike)
            else raw_repo
        )
        return LaneCheckInput(
            sink=input_val.sink,
            cwd=coerced_cwd,
            repo_path=coerced_repo,
            lane=input_val.lane,
            paths=input_val.paths,
            payload=input_val.payload,
        )
    if not isinstance(input_val, Mapping):
        raise TypeError("lane check input must be a LaneCheckInput, mapping, or None")

    has_payload = "payload" in input_val
    raw_cwd = input_val.get("cwd")
    raw_repo = _pick_field(input_val, "repo_path", "repoPath", None)
    return LaneCheckInput(
        sink=input_val.get("sink"),
        cwd=_coerce_optional_fspath(raw_cwd) if isinstance(raw_cwd, os.PathLike) else raw_cwd,
        repo_path=(
            _coerce_optional_fspath(raw_repo)
            if isinstance(raw_repo, os.PathLike)
            else raw_repo
        ),
        lane=input_val.get("lane"),
        paths=input_val.get("paths"),
        payload=input_val["payload"] if has_payload else _UNSET,
    )


@dataclass(frozen=True)
class _GitDirInspection:
    has_git_anchor: bool
    associated_paths: tuple[str, ...]
    remotes: tuple[str, ...]
    verified_worktree_repo_roots: tuple[str, ...]
    error_reason: str | None = None


def _normalize_git_remote(raw_url: str) -> str:
    s = raw_url.strip()
    while len(s) > 1 and s.endswith("/"):
        s = s[:-1]
    if len(s) > 4 and s.lower().endswith(".git"):
        s = s[:-4]
    while len(s) > 1 and s.endswith("/"):
        s = s[:-1]

    scheme_idx = s.find("://")
    if scheme_idx > 0:
        scheme = s[:scheme_idx].lower()
        if scheme == "file":
            return s.lower()
        rest = s[scheme_idx + 3 :]
        slash_idx = rest.find("/")
        authority = rest if slash_idx == -1 else rest[:slash_idx]
        raw_path = "" if slash_idx == -1 else rest[slash_idx + 1 :]
        at_idx = authority.rfind("@")
        host_port = authority if at_idx == -1 else authority[at_idx + 1 :]
        if host_port.startswith("["):
            close_br = host_port.find("]")
            host = host_port[: close_br + 1] if close_br != -1 else host_port
        else:
            colon_idx = host_port.find(":")
            host = host_port if colon_idx == -1 else host_port[:colon_idx]
        clean_path = "/".join(seg for seg in raw_path.split("/") if seg).lower()
        clean_host = host.lower()
        return f"{clean_host}/{clean_path}" if clean_path else clean_host

    if not _is_windows_drive_path(s) and not _is_unc_path(s):
        colon_idx = s.find(":")
        if (
            colon_idx > 0
            and "/" not in s[:colon_idx]
            and "\\" not in s[:colon_idx]
        ):
            host_part = s[:colon_idx]
            at_idx = host_part.rfind("@")
            host = (host_part if at_idx == -1 else host_part[at_idx + 1 :]).lower()
            clean_path = "/".join(
                seg for seg in s[colon_idx + 1 :].split("/") if seg
            ).lower()
            return f"{host}/{clean_path}" if clean_path else host

    return s.lower()


def _matches_remote_pattern(raw_remote: str, patterns: Sequence[str]) -> bool:
    trimmed = raw_remote.strip()
    if not trimmed:
        return False
    lower_raw = trimmed.lower()
    norm_remote = _normalize_git_remote(trimmed)

    for raw_pat in patterns:
        pat = raw_pat.strip()
        if not pat:
            continue
        lower_pat = pat.lower()
        if "*" in pat or "?" in pat:
            raw_re = tool_glob_to_regex(lower_pat)
            norm_re = tool_glob_to_regex(_normalize_git_remote(pat))
            if (
                raw_re.search(lower_raw) is not None
                or raw_re.search(norm_remote) is not None
                or norm_re.search(norm_remote) is not None
            ):
                return True
            continue
        norm_pat = _normalize_git_remote(pat)
        if norm_remote == norm_pat or lower_raw == lower_pat:
            return True
        if "/" in norm_pat and norm_remote.startswith(f"{norm_pat}/"):
            return True
    return False


def _strip_git_ini_value(raw_rhs: str) -> str:
    out: list[str] = []
    in_quotes = False
    escaped = False
    trimmed = raw_rhs.strip()

    for ch in trimmed:
        if escaped:
            if ch == "n":
                out.append("\n")
            elif ch == "t":
                out.append("\t")
            elif ch == "b":
                out.append("\b")
            else:
                out.append(ch)
            escaped = False
            continue
        if ch == "\\":
            if in_quotes:
                escaped = True
            else:
                out.append(ch)
            continue
        if ch == '"':
            in_quotes = not in_quotes
            continue
        if not in_quotes and ch in ("#", ";"):
            break
        out.append(ch)

    return "".join(out).strip()


def _parse_git_config_remotes(config_path: str) -> tuple[bool, list[str], str | None]:
    try:
        resolved_cfg = resolve_path_symlink_safe(config_path)
    except Exception:
        return (
            False,
            [],
            "Symlink loop or invalid path in .git/config (fail-closed)",
        )

    try:
        st = os.lstat(resolved_cfg)
    except OSError as err:
        if err.errno in (errno.ENOENT, errno.ENOTDIR, errno.ENAMETOOLONG):
            return (True, [], None)
        return (False, [], "Unable to stat .git/config safely (fail-closed)")

    if not stat.S_ISREG(st.st_mode):
        return (False, [], ".git/config is not a regular file (fail-closed)")
    if st.st_size > _MAX_GIT_CONFIG_BYTES:
        return (
            False,
            [],
            ".git/config exceeds maximum inspectable size (fail-closed)",
        )

    try:
        with open(resolved_cfg, encoding="utf-8", errors="strict") as fh:
            raw = fh.read()
    except (OSError, UnicodeDecodeError):
        return (False, [], "Unable to read .git/config safely (fail-closed)")

    if "\x00" in raw:
        return (False, [], "Null byte in .git/config (fail-closed)")

    remotes: list[str] = []
    in_remote_section = False

    for raw_line in raw.splitlines():
        trimmed = raw_line.strip()
        if not trimmed or trimmed.startswith("#") or trimmed.startswith(";"):
            continue
        if trimmed.startswith("["):
            close_idx = -1
            in_q = False
            esc = False
            for idx in range(1, len(trimmed)):
                ch = trimmed[idx]
                if esc:
                    esc = False
                    continue
                if ch == "\\" and in_q:
                    esc = True
                    continue
                if ch == '"':
                    in_q = not in_q
                    continue
                if not in_q and ch == "]":
                    close_idx = idx
                    break
            if close_idx != -1:
                header = trimmed[1:close_idx].strip().lower()
                in_remote_section = (
                    header == "remote"
                    or header.startswith("remote ")
                    or header.startswith("remote\t")
                    or header.startswith('remote"')
                    or header.startswith("remote.")
                )
                remainder = trimmed[close_idx + 1 :].strip()
                if (
                    in_remote_section
                    and remainder
                    and not remainder.startswith("#")
                    and not remainder.startswith(";")
                ):
                    inline_eq = remainder.find("=")
                    if inline_eq != -1:
                        inline_key = remainder[:inline_eq].strip().lower()
                        if inline_key in ("url", "pushurl"):
                            inline_val = _strip_git_ini_value(
                                remainder[inline_eq + 1 :]
                            )
                            if inline_val:
                                remotes.append(inline_val)
            else:
                in_remote_section = False
            continue

        if not in_remote_section:
            continue

        eq_idx = trimmed.find("=")
        if eq_idx == -1:
            continue
        key = trimmed[:eq_idx].strip().lower()
        if key in ("url", "pushurl"):
            val = _strip_git_ini_value(trimmed[eq_idx + 1 :])
            if val:
                remotes.append(val)

    return (True, remotes, None)


def _is_scp_git_remote(raw_remote: str) -> bool:
    s = raw_remote.strip()
    if (
        not s
        or _is_windows_drive_path(s)
        or (len(s) == 2 and s[0].isalpha() and s[1] == ":")
        or _is_unc_path(s)
        or s.startswith("~")
    ):
        return False
    colon_idx = s.find(":")
    if colon_idx <= 0:
        return False
    host_part = s[:colon_idx]
    if host_part in (".", "..") or "/" in host_part or "\\" in host_part:
        return False
    return True


def _discover_repo_root_remotes(repo_root: str) -> list[str]:
    candidates = [
        os.path.join(repo_root, ".git", "config"),
        os.path.join(repo_root, "config"),
    ]
    try:
        with os.scandir(repo_root) as it:
            count = 0
            for entry in it:
                if entry.name == ".git" or entry.name.startswith("."):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    candidates.append(
                        os.path.join(repo_root, entry.name, ".git", "config")
                    )
                    count += 1
                    if count >= 128:
                        break
    except OSError:
        pass

    out: list[str] = []
    for cfg in candidates:
        if not os.path.exists(cfg):
            continue
        ok, remotes, _ = _parse_git_config_remotes(cfg)
        if ok:
            for rem in remotes:
                norm = _normalize_git_remote(rem)
                if norm and not norm.startswith("/") and not norm.startswith("file:"):
                    out.append(norm)
    return out


def _inspect_single_git_directory_anchor(
    dir_path: str, home_dir: str
) -> _GitDirInspection:
    dot_git_path = os.path.join(dir_path, ".git")
    try:
        raw_stat = os.lstat(dot_git_path)
    except OSError as err:
        if err.errno in (errno.ENOENT, errno.ENOTDIR, errno.ENAMETOOLONG):
            return _GitDirInspection(
                has_git_anchor=False,
                associated_paths=(),
                remotes=(),
                verified_worktree_repo_roots=(),
            )
        return _GitDirInspection(
            has_git_anchor=True,
            associated_paths=(),
            remotes=(),
            verified_worktree_repo_roots=(),
            error_reason="Unable to inspect ancestor .git entry safely (fail-closed)",
        )

    try:
        resolved_dot_git = _strip_trailing_separators(
            resolve_path_symlink_safe(dot_git_path)
        )
    except Exception:
        return _GitDirInspection(
            has_git_anchor=True,
            associated_paths=(),
            remotes=(),
            verified_worktree_repo_roots=(),
            error_reason="Symlink loop or invalid target in ancestor .git entry (fail-closed)",
        )

    if stat.S_ISLNK(raw_stat.st_mode):
        try:
            target_stat = os.lstat(resolved_dot_git)
        except OSError:
            assoc = [resolved_dot_git]
            if os.path.basename(resolved_dot_git).lower() == ".git":
                assoc.append(
                    _strip_trailing_separators(os.path.dirname(resolved_dot_git))
                )
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(assoc),
                remotes=(),
                verified_worktree_repo_roots=(),
            )
    else:
        target_stat = raw_stat

    associated_paths: list[str] = [resolved_dot_git]
    assoc_seen: set[str] = {resolved_dot_git}

    def add_assoc(p: str) -> None:
        if p not in assoc_seen:
            assoc_seen.add(p)
            associated_paths.append(p)

    verified_wt_roots: list[str] = []
    is_git_file = False

    if stat.S_ISREG(target_stat.st_mode):
        is_git_file = True
        if target_stat.st_size > _MAX_GIT_METADATA_BYTES:
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(associated_paths),
                remotes=(),
                verified_worktree_repo_roots=(),
                error_reason="Ancestor .git worktree file exceeds maximum size (fail-closed)",
            )
        try:
            with open(resolved_dot_git, encoding="utf-8") as fh:
                content = fh.read()
        except Exception:
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(associated_paths),
                remotes=(),
                verified_worktree_repo_roots=(),
                error_reason="Unable to read ancestor .git worktree file (fail-closed)",
            )
        if "\x00" in content:
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(associated_paths),
                remotes=(),
                verified_worktree_repo_roots=(),
                error_reason="Null byte in ancestor .git worktree file (fail-closed)",
            )
        first_line = next(
            (ln.strip() for ln in content.splitlines() if ln.strip()), ""
        )
        if not first_line or not first_line.lower().startswith("gitdir:"):
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(associated_paths),
                remotes=(),
                verified_worktree_repo_roots=(),
                error_reason='Malformed ancestor .git worktree file (expected "gitdir: <path>")',
            )
        raw_git_dir_target = first_line[7:].strip()
        if not raw_git_dir_target:
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(associated_paths),
                remotes=(),
                verified_worktree_repo_roots=(),
                error_reason="Empty gitdir target in ancestor .git worktree file (fail-closed)",
            )
        try:
            git_dir = _strip_trailing_separators(
                resolve_path_symlink_safe(
                    raw_git_dir_target, os.path.dirname(resolved_dot_git)
                )
            )
        except Exception:
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(associated_paths),
                remotes=(),
                verified_worktree_repo_roots=(),
                error_reason="Symlink loop in .git worktree gitdir target (fail-closed)",
            )
        add_assoc(git_dir)
    elif stat.S_ISDIR(target_stat.st_mode):
        git_dir = resolved_dot_git
    else:
        return _GitDirInspection(
            has_git_anchor=True,
            associated_paths=tuple(associated_paths),
            remotes=(),
            verified_worktree_repo_roots=(),
            error_reason="Unsupported ancestor .git special file type (fail-closed)",
        )

    common_git_dir = git_dir
    common_dir_file = os.path.join(git_dir, "commondir")
    common_lstat: os.stat_result | None = None
    try:
        common_lstat = os.lstat(common_dir_file)
    except OSError as err:
        if err.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ENAMETOOLONG):
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(associated_paths),
                remotes=(),
                verified_worktree_repo_roots=(),
                error_reason="Unable to inspect .git/commondir safely (fail-closed)",
            )

    if common_lstat is not None:
        try:
            resolved_common_file = _strip_trailing_separators(
                resolve_path_symlink_safe(common_dir_file)
            )
        except SymlinkLoopError:
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(associated_paths),
                remotes=(),
                verified_worktree_repo_roots=(),
                error_reason="Symlink loop in .git/commondir (fail-closed)",
            )
        except Exception as err:
            is_loop = getattr(err, "errno", None) == getattr(os, "ELOOP", 40)
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(associated_paths),
                remotes=(),
                verified_worktree_repo_roots=(),
                error_reason=(
                    "Symlink loop in .git/commondir (fail-closed)"
                    if is_loop
                    else "Unable to resolve .git/commondir target safely (fail-closed)"
                ),
            )
        add_assoc(resolved_common_file)

        try:
            st_common = os.lstat(resolved_common_file)
        except OSError:
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(associated_paths),
                remotes=(),
                verified_worktree_repo_roots=(),
                error_reason="Dangling or unreadable .git/commondir target (fail-closed)",
            )
        if (
            not stat.S_ISREG(st_common.st_mode)
            or st_common.st_size > _MAX_GIT_METADATA_BYTES
        ):
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(associated_paths),
                remotes=(),
                verified_worktree_repo_roots=(),
                error_reason="Invalid .git/commondir metadata file (fail-closed)",
            )
        try:
            with open(resolved_common_file, encoding="utf-8", errors="strict") as fh:
                raw_common = fh.read()
        except Exception:
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(associated_paths),
                remotes=(),
                verified_worktree_repo_roots=(),
                error_reason="Unable to read .git/commondir metadata file (fail-closed)",
            )
        if "\x00" in raw_common or not raw_common.strip():
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(associated_paths),
                remotes=(),
                verified_worktree_repo_roots=(),
                error_reason="Malformed .git/commondir metadata file (fail-closed)",
            )
        try:
            common_git_dir = _strip_trailing_separators(
                resolve_path_symlink_safe(raw_common.strip(), git_dir)
            )
        except Exception:
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(associated_paths),
                remotes=(),
                verified_worktree_repo_roots=(),
                error_reason="Symlink loop or invalid path in .git/commondir (fail-closed)",
            )
        add_assoc(common_git_dir)

    common_repo_root: str | None = None
    if os.path.basename(common_git_dir).lower() == ".git":
        common_repo_root = _strip_trailing_separators(os.path.dirname(common_git_dir))
        add_assoc(common_repo_root)
    else:
        probe = common_git_dir
        for _ in range(8):
            parent = os.path.dirname(probe)
            if not parent or parent == probe:
                break
            if os.path.basename(probe).lower() == ".git":
                add_assoc(_strip_trailing_separators(probe))
                common_repo_root = _strip_trailing_separators(parent)
                add_assoc(common_repo_root)
                break
            probe = parent

    if is_git_file and common_repo_root is not None:
        worktrees_dir = _strip_trailing_separators(
            os.path.join(common_git_dir, "worktrees")
        )
        back_gitdir_file = os.path.join(git_dir, "gitdir")
        try:
            common_git_st = os.lstat(common_git_dir)
            worktrees_st = os.lstat(worktrees_dir)
            if (
                stat.S_ISDIR(common_git_st.st_mode)
                and stat.S_ISDIR(worktrees_st.st_mode)
                and _is_inside_root(git_dir, worktrees_dir, False)
                and git_dir != worktrees_dir
                and os.path.exists(back_gitdir_file)
            ):
                resolved_back = _strip_trailing_separators(
                    resolve_path_symlink_safe(back_gitdir_file)
                )
                if (
                    _is_inside_root(resolved_back, common_git_dir, False)
                    and resolved_back != common_git_dir
                ):
                    back_st = os.lstat(resolved_back)
                    if (
                        stat.S_ISREG(back_st.st_mode)
                        and back_st.st_size <= _MAX_GIT_METADATA_BYTES
                    ):
                        with open(resolved_back, encoding="utf-8", errors="strict") as fh:
                            raw_back = fh.read()
                        if "\x00" not in raw_back and raw_back.strip():
                            back_target = _strip_trailing_separators(
                                resolve_path_symlink_safe(raw_back.strip(), git_dir)
                            )
                            if back_target == resolved_dot_git:
                                verified_wt_roots.append(common_repo_root)
        except Exception:
            pass

    for g_dir in dict.fromkeys((git_dir, common_git_dir)):
        alt_file = os.path.join(g_dir, "objects", "info", "alternates")
        alt_lstat: os.stat_result | None = None
        try:
            alt_lstat = os.lstat(alt_file)
        except OSError as err:
            if err.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ENAMETOOLONG):
                return _GitDirInspection(
                    has_git_anchor=True,
                    associated_paths=tuple(associated_paths),
                    remotes=(),
                    verified_worktree_repo_roots=(),
                    error_reason="Unable to inspect .git/objects/info/alternates safely (fail-closed)",
                )

        if alt_lstat is not None:
            try:
                resolved_alt = _strip_trailing_separators(
                    resolve_path_symlink_safe(alt_file)
                )
            except SymlinkLoopError:
                return _GitDirInspection(
                    has_git_anchor=True,
                    associated_paths=tuple(associated_paths),
                    remotes=(),
                    verified_worktree_repo_roots=(),
                    error_reason="Symlink loop in .git/objects/info/alternates (fail-closed)",
                )
            except Exception as err:
                is_loop = getattr(err, "errno", None) == getattr(os, "ELOOP", 40)
                return _GitDirInspection(
                    has_git_anchor=True,
                    associated_paths=tuple(associated_paths),
                    remotes=(),
                    verified_worktree_repo_roots=(),
                    error_reason=(
                        "Symlink loop in .git/objects/info/alternates (fail-closed)"
                        if is_loop
                        else "Unable to resolve .git/objects/info/alternates target safely (fail-closed)"
                    ),
                )
            add_assoc(resolved_alt)

            try:
                alt_stat = os.lstat(resolved_alt)
            except OSError:
                return _GitDirInspection(
                    has_git_anchor=True,
                    associated_paths=tuple(associated_paths),
                    remotes=(),
                    verified_worktree_repo_roots=(),
                    error_reason="Dangling or unreadable .git/objects/info/alternates target (fail-closed)",
                )
            if (
                not stat.S_ISREG(alt_stat.st_mode)
                or alt_stat.st_size > _MAX_GIT_METADATA_BYTES
            ):
                return _GitDirInspection(
                    has_git_anchor=True,
                    associated_paths=tuple(associated_paths),
                    remotes=(),
                    verified_worktree_repo_roots=(),
                    error_reason="Invalid .git/objects/info/alternates file (fail-closed)",
                )
            try:
                with open(resolved_alt, encoding="utf-8", errors="strict") as fh:
                    alt_raw = fh.read()
            except Exception:
                return _GitDirInspection(
                    has_git_anchor=True,
                    associated_paths=tuple(associated_paths),
                    remotes=(),
                    verified_worktree_repo_roots=(),
                    error_reason="Unable to read .git/objects/info/alternates file (fail-closed)",
                )
            if "\x00" in alt_raw:
                return _GitDirInspection(
                    has_git_anchor=True,
                    associated_paths=tuple(associated_paths),
                    remotes=(),
                    verified_worktree_repo_roots=(),
                    error_reason="Null byte in .git/objects/info/alternates (fail-closed)",
                )
            objects_base = os.path.join(g_dir, "objects")
            for line in alt_raw.splitlines():
                trimmed_line = line.strip()
                if not trimmed_line or trimmed_line.startswith("#"):
                    continue
                try:
                    resolved_obj = _strip_trailing_separators(
                        resolve_path_symlink_safe(trimmed_line, objects_base)
                    )
                    add_assoc(resolved_obj)
                except Exception:
                    return _GitDirInspection(
                        has_git_anchor=True,
                        associated_paths=tuple(associated_paths),
                        remotes=(),
                        verified_worktree_repo_roots=(),
                        error_reason="Symlink loop or invalid path in .git/objects/info/alternates (fail-closed)",
                    )

    remotes: list[str] = []
    remotes_seen: set[str] = set()
    for g_dir in dict.fromkeys((common_git_dir, git_dir)):
        ok_cfg, cfg_remotes, cfg_reason = _parse_git_config_remotes(
            os.path.join(g_dir, "config")
        )
        if not ok_cfg:
            return _GitDirInspection(
                has_git_anchor=True,
                associated_paths=tuple(associated_paths),
                remotes=(),
                verified_worktree_repo_roots=(),
                error_reason=cfg_reason,
            )
        for rem in cfg_remotes:
            if rem not in remotes_seen:
                remotes_seen.add(rem)
                remotes.append(rem)
            uri_kind, uri_val = _parse_strict_file_uri(rem)
            if uri_kind == "error":
                return _GitDirInspection(
                    has_git_anchor=True,
                    associated_paths=tuple(associated_paths),
                    remotes=tuple(remotes),
                    verified_worktree_repo_roots=(),
                    error_reason=f"Invalid file:// git remote URI: {uri_val}",
                )
            if uri_kind == "ok":
                try:
                    add_assoc(
                        _strip_trailing_separators(
                            _normalize_single_leading_slash_posix(uri_val)
                        )
                    )
                    add_assoc(
                        _strip_trailing_separators(resolve_path_symlink_safe(uri_val))
                    )
                except Exception:
                    return _GitDirInspection(
                        has_git_anchor=True,
                        associated_paths=tuple(associated_paths),
                        remotes=tuple(remotes),
                        verified_worktree_repo_roots=(),
                        error_reason="Symlink loop in local file:// git remote (fail-closed)",
                    )
            elif (
                not _starts_with_non_file_uri_scheme(rem)
                and not _is_scp_git_remote(rem)
                and (
                    "/" in rem
                    or "\\" in rem
                    or rem.startswith("~")
                    or rem in ("..", ".")
                    or _is_windows_drive_path(rem)
                    or _is_unc_path(rem)
                )
            ):
                if os.sep == "/" and (
                    _is_windows_drive_path(rem) or _is_unc_path(rem)
                ):
                    raw_shadow = (
                        rem[2:].replace("\\", "/")
                        if _is_windows_drive_path(rem)
                        else rem.replace("\\", "/")
                    )
                    add_assoc(
                        _strip_trailing_separators(
                            _normalize_single_leading_slash_posix(raw_shadow)
                        )
                    )
                    return _GitDirInspection(
                        has_git_anchor=True,
                        associated_paths=tuple(associated_paths),
                        remotes=tuple(remotes),
                        verified_worktree_repo_roots=(),
                        error_reason="Cross-platform Windows/UNC path in local git remote (fail-closed)",
                    )
                anchor_base = common_repo_root or dir_path
                canon_rem = _canonicalize_lane_path_variants(
                    rem, base_dir=anchor_base, home_dir=home_dir
                )
                if not canon_rem.ok:
                    return _GitDirInspection(
                        has_git_anchor=True,
                        associated_paths=tuple(associated_paths),
                        remotes=tuple(remotes),
                        verified_worktree_repo_roots=(),
                        error_reason=canon_rem.reason,
                    )
                for variant in canon_rem.values:
                    add_assoc(variant.lexical_path)
                    add_assoc(variant.resolved_path)

    return _GitDirInspection(
        has_git_anchor=True,
        associated_paths=tuple(associated_paths),
        remotes=tuple(remotes),
        verified_worktree_repo_roots=tuple(verified_wt_roots),
    )


def _inspect_git_ancestry(
    resolved_path: str,
    home_dir: str,
    dir_cache: dict[str, _GitDirInspection],
) -> _GitDirInspection:
    associated_paths: list[str] = []
    remotes: list[str] = []
    verified_wt_roots: list[str] = []
    has_git_anchor = False

    current = _strip_trailing_separators(resolved_path)
    for _ in range(128):
        info = dir_cache.get(current)
        if info is None:
            info = _inspect_single_git_directory_anchor(current, home_dir)
            dir_cache[current] = info
        if info.error_reason is not None:
            return info
        if info.has_git_anchor:
            has_git_anchor = True
            associated_paths.extend(info.associated_paths)
            remotes.extend(info.remotes)
            verified_wt_roots.extend(info.verified_worktree_repo_roots)
        parent = _strip_trailing_separators(os.path.dirname(current))
        if not parent or parent == current:
            break
        current = parent

    return _GitDirInspection(
        has_git_anchor=has_git_anchor,
        associated_paths=tuple(associated_paths),
        remotes=tuple(remotes),
        verified_worktree_repo_roots=tuple(verified_wt_roots),
    )


def _resolve_effective_policy(
    requested_sink: Any,
    options: LaneIsolationPolicyOptions,
) -> tuple[bool, _ResolvedLanePolicy | None, str, bool, LaneCheckResult | None]:
    raw_fallback: Any = (
        requested_sink if requested_sink is not None else options.sink
    )
    fallback_check = (
        None if raw_fallback is None else _inspect_sink_identifier(raw_fallback)
    )
    fallback_sink = (
        (
            _sanitize_sink_for_output(fallback_check.sink)
            if fallback_check.ok
            else fallback_check.sink_for_output
        )
        if fallback_check is not None
        else ""
    )

    def make_policy_error(
        reason: str, sink_override: str | None = None
    ) -> tuple[bool, None, str, bool, LaneCheckResult]:
        eff_sink = fallback_sink if sink_override is None else sink_override
        return (
            False,
            None,
            eff_sink,
            True,
            LaneCheckResult(
                allowed=False,
                code="LANE_POLICY_INVALID_FAIL_CLOSED",
                reason=reason,
                sink=eff_sink,
                restricted_sink=True,
            ),
        )

    use_env = options.use_env if options.use_env is not None else True
    env: Mapping[str, str | None] = (
        (options.env if options.env is not None else os.environ) if use_env else {}
    )
    home_dir = (
        options.home_dir if options.home_dir is not None else os.path.expanduser("~")
    )
    case_insensitive_denied = (
        options.case_insensitive_paths
        if options.case_insensitive_paths is not None
        else (sys.platform == "darwin" or os.name == "nt")
    )
    max_depth = options.max_depth

    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        return make_policy_error("Invalid maxDepth in lane isolation policy")

    explicit_request_base_dir: str | None = None
    if options.base_dir is not None:
        if not isinstance(options.base_dir, str):
            return make_policy_error("options.base_dir must be a string")
        ok_exp, exp_path = _expand_tilde(options.base_dir.strip(), home_dir)
        if not ok_exp:
            return make_policy_error(exp_path)
        if not os.path.isabs(exp_path):
            return make_policy_error("options.baseDir must be an absolute path")
        explicit_request_base_dir = _strip_trailing_separators(exp_path)

    config_base_dir = explicit_request_base_dir or os.getcwd()

    opt_restricted_sinks: list[str] | None = None
    try:
        if options.restricted_sinks is not None:
            opt_restricted_sinks = _validate_sink_pattern_array(
                options.restricted_sinks, "restrictedSinks"
            )
            if not opt_restricted_sinks:
                return make_policy_error(
                    'Explicit "restrictedSinks" array must not be empty (fail-closed)'
                )
        opt_denied_roots = _validate_string_array(
            options.denied_lane_roots, "deniedLaneRoots"
        )
        opt_denied_lanes = [
            l.lower()
            for l in _validate_string_array(options.denied_lanes, "deniedLanes")
        ]
        opt_allowed_roots = _validate_string_array(
            options.allowed_lane_roots, "allowedLaneRoots"
        )
        opt_allowed_lanes: list[str] | None = None
        if options.allowed_lanes is not None:
            opt_allowed_lanes = [
                l.lower()
                for l in _validate_string_array(options.allowed_lanes, "allowedLanes")
            ]
        opt_denied_remotes = _validate_string_array(
            options.denied_remotes, "deniedRemotes"
        )
        opt_allowed_remotes: list[str] | None = None
        if options.allowed_remotes is not None:
            opt_allowed_remotes = _validate_string_array(
                options.allowed_remotes, "allowedRemotes"
            )
    except Exception as err:
        return make_policy_error(str(err))

    try:
        env_restricted_sinks = _parse_env_sink_list(
            env.get("MCP_CORDON_RESTRICTED_SINKS")
        )
    except Exception as err:
        return make_policy_error(str(err))
    env_denied_roots = _parse_env_list(env.get("MCP_CORDON_DENY_ROOTS"), True)
    env_denied_lanes = [
        l.lower() for l in _parse_env_list(env.get("MCP_CORDON_DENY_LANES"), True)
    ]
    env_denied_remotes = _parse_env_list(env.get("MCP_CORDON_DENY_REMOTES"), False)

    policy_sources: list[tuple[_ParsedConfigDoc, str]] = []
    seen_policy_paths: set[str] = set()
    raw_policy_files: list[tuple[str, str]] = []

    raw_env_policy = env.get("MCP_CORDON_LANE_POLICY_FILE")
    env_policy_file = raw_env_policy.strip() if isinstance(raw_env_policy, str) else ""
    if env_policy_file:
        raw_policy_files.append((env_policy_file, config_base_dir))
    if options.policy_file_path:
        raw_policy_files.append((options.policy_file_path, config_base_dir))

    for raw_path, base_for_resolve in raw_policy_files:
        resolved_file_path = (
            raw_path
            if os.path.isabs(raw_path)
            else os.path.abspath(os.path.join(base_for_resolve, raw_path))
        )
        if resolved_file_path in seen_policy_paths:
            continue
        seen_policy_paths.add(resolved_file_path)
        try:
            raw_doc = load_lane_policy_file(resolved_file_path)
            parsed_doc = _parse_lane_config_document(raw_doc, "policy")
            policy_sources.append((parsed_doc, os.path.dirname(resolved_file_path)))
        except Exception as err:
            return make_policy_error(str(err))

    policy_file_sink = next(
        (doc.sink for doc, _ in reversed(policy_sources) if doc.sink), None
    )
    raw_sink_choice: Any = (
        requested_sink
        if requested_sink is not None
        else (options.sink if options.sink is not None else policy_file_sink)
    )
    if raw_sink_choice is None:
        return make_policy_error("Target sink identifier is missing or empty", "")
    sink_check = _inspect_sink_identifier(raw_sink_choice)
    if not sink_check.ok:
        return (
            False,
            None,
            sink_check.sink_for_output,
            True,
            LaneCheckResult(
                allowed=False,
                code=sink_check.code,
                reason=sink_check.reason,
                sink=sink_check.sink_for_output,
                restricted_sink=True,
            ),
        )
    raw_sink = sink_check.sink
    sink = _sanitize_sink_for_output(raw_sink)

    policy_restricted_sinks = [
        s
        for doc, _ in policy_sources
        if doc.restricted_sinks is not None
        for s in doc.restricted_sinks
    ]
    has_explicit_restricted_sinks = (
        opt_restricted_sinks is not None
        or any(doc.restricted_sinks is not None for doc, _ in policy_sources)
        or len(env_restricted_sinks) > 0
    )

    effective_restricted_sinks: tuple[str, ...] | None = (
        tuple(
            [
                *(opt_restricted_sinks or []),
                *policy_restricted_sinks,
                *env_restricted_sinks,
            ]
        )
        if has_explicit_restricted_sinks
        else None
    )

    policy_require_context = next(
        (
            doc.require_context
            for doc, _ in reversed(policy_sources)
            if doc.require_context is not None
        ),
        None,
    )
    eff_require_context = (
        options.require_context
        if options.require_context is not None
        else (policy_require_context if policy_require_context is not None else True)
    )

    if effective_restricted_sinks is not None:
        if not _matches_sink_pattern(raw_sink, effective_restricted_sinks):
            return (
                True,
                _ResolvedLanePolicy(
                    restricted_sinks=effective_restricted_sinks,
                    denied_lanes=frozenset(),
                    allowed_lanes=None,
                    denied_roots=(),
                    allowed_roots=(),
                    denied_remotes=(),
                    allowed_remotes=None,
                    known_root_parents=frozenset(),
                    require_context=eff_require_context,
                    home_dir=home_dir,
                    explicit_request_base_dir=explicit_request_base_dir,
                    case_insensitive_denied=case_insensitive_denied,
                    max_depth=max_depth,
                ),
                sink,
                False,
                None,
            )

    policy_stack_entry = next(
        (
            (doc, doc_dir)
            for doc, doc_dir in reversed(policy_sources)
            if doc.stack_config_path
        ),
        None,
    )
    raw_env_stack = env.get("MCP_CORDON_STACK_CONFIG")
    env_stack = raw_env_stack.strip() if isinstance(raw_env_stack, str) else ""
    stack_config_path = (
        options.stack_config_path
        or (policy_stack_entry[0].stack_config_path if policy_stack_entry else None)
        or (env_stack or None)
    )

    stack_doc: _ParsedConfigDoc | None = None
    stack_file_dir = config_base_dir
    if stack_config_path:
        try:
            stack_resolve_base = (
                config_base_dir
                if options.stack_config_path
                else (policy_stack_entry[1] if policy_stack_entry else config_base_dir)
            )
            resolved_stack_path = (
                stack_config_path
                if os.path.isabs(stack_config_path)
                else os.path.abspath(
                    os.path.join(stack_resolve_base, stack_config_path)
                )
            )
            raw_stack = load_lane_policy_file(resolved_stack_path)
            stack_doc = _parse_lane_config_document(raw_stack, "stack")
            stack_file_dir = os.path.dirname(resolved_stack_path)
        except Exception as err:
            return make_policy_error(str(err), sink)

    effective_denied_lanes: set[str] = {
        *opt_denied_lanes,
        *(l for doc, _ in policy_sources for l in doc.denied_lanes),
        *env_denied_lanes,
        *(stack_doc.denied_lanes if stack_doc is not None else ()),
    }

    policy_allowed_entries = [
        doc for doc, _ in policy_sources if doc.allowed_lanes is not None
    ]
    has_immutable_allowed_lanes = (
        opt_allowed_lanes is not None or len(policy_allowed_entries) > 0
    )

    effective_allowed_lanes: set[str] | None = None
    if has_immutable_allowed_lanes or (
        stack_doc is not None and stack_doc.allowed_lanes is not None
    ):
        raw_allowed_lanes = [
            *(opt_allowed_lanes or []),
            *(
                l
                for doc in policy_allowed_entries
                for l in (doc.allowed_lanes or ())
            ),
            *(
                (stack_doc.allowed_lanes or ())
                if (not has_immutable_allowed_lanes and stack_doc is not None)
                else ()
            ),
        ]
        effective_allowed_lanes = {
            lane for lane in raw_allowed_lanes if lane not in effective_denied_lanes
        }

    denied_roots: list[_DeniedRootEntry] = []
    allowed_roots: list[_AllowedRootEntry] = []
    denied_remote_patterns: list[str] = []
    denied_remote_seen: set[str] = set()
    allowed_remote_patterns: list[str] = list(opt_allowed_remotes or [])
    has_explicit_allowed_remotes = opt_allowed_remotes is not None
    known_root_parents: set[str] = set()

    def add_denied_remote(pat: str) -> None:
        if pat not in denied_remote_seen:
            denied_remote_seen.add(pat)
            denied_remote_patterns.append(pat)

    for rem in (*opt_denied_remotes, *env_denied_remotes):
        add_denied_remote(rem)

    def add_parent_hint(resolved_root: str) -> None:
        parent = os.path.dirname(resolved_root)
        if parent and parent != resolved_root and parent not in (os.sep, "/"):
            known_root_parents.add(parent)

    def add_denied_root(
        raw_root: str, base_for_root: str, lane: str | None = None
    ) -> None:
        canon = _canonicalize_config_root(raw_root, base_for_root, home_dir)
        denied_roots.append(
            _DeniedRootEntry(
                lexical_root=_strip_trailing_separators(canon.lexical_path),
                resolved_root=_strip_trailing_separators(canon.resolved_path),
                lane=lane,
            )
        )
        add_parent_hint(canon.resolved_path)

    def add_allowed_root(raw_root: str, base_for_root: str, lane: str) -> None:
        canon = _canonicalize_config_root(raw_root, base_for_root, home_dir)
        hits_denied = any(
            _is_inside_root(
                canon.resolved_path, d.resolved_root, case_insensitive_denied
            )
            or _is_inside_root(
                canon.lexical_path, d.lexical_root, case_insensitive_denied
            )
            for d in denied_roots
        )
        if hits_denied:
            add_parent_hint(canon.resolved_path)
            return
        allowed_roots.append(
            _AllowedRootEntry(
                lane=lane,
                resolved_root=_strip_trailing_separators(canon.resolved_path),
            )
        )
        add_parent_hint(canon.resolved_path)

    try:
        for r in opt_denied_roots:
            add_denied_root(r, config_base_dir)
        for doc, doc_dir in policy_sources:
            for rem in doc.denied_remotes:
                add_denied_remote(rem)
            if doc.allowed_remotes is not None:
                has_explicit_allowed_remotes = True
                allowed_remote_patterns.extend(doc.allowed_remotes)
            for r in doc.denied_lane_roots:
                add_denied_root(r, doc_dir)
            for lane_def in doc.lane_definitions:
                if lane_def.explicitly_denied or lane_def.name in effective_denied_lanes:
                    effective_denied_lanes.add(lane_def.name)
                    for r in lane_def.roots:
                        add_denied_root(r, doc_dir, lane_def.name)
                    for rem in lane_def.remotes:
                        add_denied_remote(rem)
            for repo in doc.repos:
                if repo.explicitly_denied or (
                    repo.lane is not None and repo.lane in effective_denied_lanes
                ):
                    add_denied_root(repo.path, doc_dir, repo.lane)
                    for rem in repo.remotes:
                        add_denied_remote(rem)
        for r in env_denied_roots:
            add_denied_root(r, config_base_dir)

        if stack_doc is not None:
            for rem in stack_doc.denied_remotes:
                add_denied_remote(rem)
            if (
                not has_explicit_allowed_remotes
                and stack_doc.allowed_remotes is not None
                and effective_allowed_lanes is None
            ):
                has_explicit_allowed_remotes = True
                allowed_remote_patterns.extend(stack_doc.allowed_remotes)
            for r in stack_doc.denied_lane_roots:
                add_denied_root(r, stack_file_dir)
            for lane_def in stack_doc.lane_definitions:
                if lane_def.explicitly_denied or lane_def.name in effective_denied_lanes:
                    effective_denied_lanes.add(lane_def.name)
                    for r in lane_def.roots:
                        add_denied_root(r, stack_file_dir, lane_def.name)
                    for rem in lane_def.remotes:
                        add_denied_remote(rem)
            for repo in stack_doc.repos:
                if repo.explicitly_denied or (
                    repo.lane is not None and repo.lane in effective_denied_lanes
                ):
                    add_denied_root(repo.path, stack_file_dir, repo.lane)
                    for rem in repo.remotes:
                        add_denied_remote(rem)

        for d in denied_roots:
            for discovered_rem in _discover_repo_root_remotes(d.resolved_root):
                add_denied_remote(discovered_rem)

        for r in opt_allowed_roots:
            add_allowed_root(r, config_base_dir, "allowed")

        def ingest_doc_allowed(
            doc: _ParsedConfigDoc, doc_dir: str, is_stack: bool
        ) -> None:
            if not is_stack or effective_allowed_lanes is None:
                for lane_label, root_str in doc.allowed_lane_roots:
                    add_allowed_root(root_str, doc_dir, lane_label)
            for lane_def in doc.lane_definitions:
                if lane_def.explicitly_denied or lane_def.name in effective_denied_lanes:
                    continue
                if (
                    effective_allowed_lanes is not None
                    and lane_def.name not in effective_allowed_lanes
                ):
                    continue
                for r in lane_def.roots:
                    add_allowed_root(r, doc_dir, lane_def.name)
            for repo in doc.repos:
                if repo.explicitly_denied:
                    continue
                if repo.lane is not None:
                    if repo.lane in effective_denied_lanes:
                        continue
                    if (
                        effective_allowed_lanes is not None
                        and repo.lane not in effective_allowed_lanes
                    ):
                        continue
                    add_allowed_root(repo.path, doc_dir, repo.lane)
                elif repo.explicitly_allowed and (
                    not is_stack or effective_allowed_lanes is None
                ):
                    add_allowed_root(repo.path, doc_dir, "allowed")

        for doc, doc_dir in policy_sources:
            ingest_doc_allowed(doc, doc_dir, False)
        if stack_doc is not None:
            ingest_doc_allowed(stack_doc, stack_file_dir, True)
    except Exception as err:
        return make_policy_error(str(err), sink)

    return (
        True,
        _ResolvedLanePolicy(
            restricted_sinks=effective_restricted_sinks,
            denied_lanes=frozenset(effective_denied_lanes),
            allowed_lanes=(
                frozenset(effective_allowed_lanes)
                if effective_allowed_lanes is not None
                else None
            ),
            denied_roots=tuple(denied_roots),
            allowed_roots=tuple(allowed_roots),
            denied_remotes=tuple(denied_remote_patterns),
            allowed_remotes=(
                tuple(allowed_remote_patterns)
                if has_explicit_allowed_remotes
                else None
            ),
            known_root_parents=frozenset(known_root_parents),
            require_context=eff_require_context,
            home_dir=home_dir,
            explicit_request_base_dir=explicit_request_base_dir,
            case_insensitive_denied=case_insensitive_denied,
            max_depth=max_depth,
        ),
        sink,
        True,
        None,
    )


def _strip_trailing_punctuation(token: str, strip_emphasis: bool = False) -> str:
    out = token
    trailer_chars = ",:;!?)]}*>" + "\"'`" if strip_emphasis else ",:;!?)]}"
    while out:
        last = out[-1]
        if last in trailer_chars:
            out = out[:-1]
            continue
        if last == ".":
            prev = out[-2] if len(out) >= 2 else None
            if prev is None or prev in (".", "/", "\\"):
                break
            out = out[:-1]
            continue
        break
    return out


def _is_ascii_letter(ch: str) -> bool:
    code = ord(ch)
    return (65 <= code <= 90) or (97 <= code <= 122)


def _is_url_scheme_char(ch: str) -> bool:
    code = ord(ch)
    return (
        (65 <= code <= 90)
        or (97 <= code <= 122)
        or (48 <= code <= 57)
        or ch in ("+", "-", ".")
    )


def _is_word_char(ch: str) -> bool:
    code = ord(ch)
    return (65 <= code <= 90) or (97 <= code <= 122) or (48 <= code <= 57) or code == 95


def _find_non_file_url_spans(text: str) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    search_from = 0
    n = len(text)
    while search_from < n:
        idx = text.find("://", search_from)
        if idx == -1:
            break
        start = idx
        min_start = max(0, idx - 32)
        while start > min_start and _is_url_scheme_char(text[start - 1]):
            start -= 1
        while start < idx and not _is_ascii_letter(text[start]):
            start += 1
        if start < idx and (start == 0 or not _is_word_char(text[start - 1])):
            scheme = text[start:idx].lower()
            end = idx + 3
            while end < n and text[end] not in _URL_STOP_CHARS:
                end += 1
            if end > idx + 3 and scheme != "file":
                spans.append((start, end, text[start:end]))
                search_from = end
                continue
        search_from = idx + 3
    return spans


def _mask_spans_with_spaces(text: str, spans: Sequence[tuple[int, int]]) -> str:
    if not spans:
        return text
    sorted_spans = sorted(spans, key=lambda item: item[0])
    parts: list[str] = []
    cursor = 0
    for span_s, span_e in sorted_spans:
        s = max(cursor, span_s)
        e = max(s, span_e)
        if s > cursor:
            parts.append(text[cursor:s])
        if e > s:
            parts.append(" " * (e - s))
        cursor = e
    if cursor < len(text):
        parts.append(text[cursor:])
    return "".join(parts)


def _has_path_like_hint(text: str) -> bool:
    return "/" in text or "\\" in text or "file:" in text.lower()


def _strip_leading_delimiters(token: str) -> str:
    start = 0
    n = len(token)
    while start < n:
        ch = token[start]
        if ch not in _LEADING_DELIMITER_CHARS:
            break
        if ch == "%" and _starts_with_forbidden_encoding(token[start:]):
            break
        start += 1
    return token if start == 0 else token[start:]


def _extract_delimited_spans(text: str) -> tuple[list[str], bool]:
    seen_list: list[str] = []
    seen_set: set[str] = set()

    def record_span(raw: str) -> bool:
        if not raw or not _has_path_like_hint(raw):
            return True
        if raw not in seen_set:
            if len(seen_set) >= _MAX_DELIMITED_PATH_SPANS:
                return False
            seen_set.add(raw)
            seen_list.append(raw)
        return True

    for quote in ('"', "'", "`"):
        first_idx = text.find(quote)
        if first_idx == -1:
            continue
        i = text.find(quote, first_idx + 1)
        if i == -1:
            continue
        prev_pos = first_idx
        next_nl = text.find("\n", first_idx + 1)
        next_cr = text.find("\r", first_idx + 1)

        while i != -1:
            if i > prev_pos + 1:
                if next_nl != -1 and next_nl <= prev_pos:
                    next_nl = text.find("\n", prev_pos + 1)
                if next_cr != -1 and next_cr <= prev_pos:
                    next_cr = text.find("\r", prev_pos + 1)
                has_line_break = (next_nl != -1 and next_nl < i) or (
                    next_cr != -1 and next_cr < i
                )
                if not has_line_break:
                    inner = text[prev_pos + 1 : i]
                    if not record_span(inner):
                        return (seen_list, True)
                    if (
                        quote == '"'
                        and prev_pos > 0
                        and text[prev_pos - 1] == "\\"
                        and text[i - 1] == "\\"
                    ):
                        if not record_span(inner[:-1]):
                            return (seen_list, True)
            prev_pos = i
            i = text.find(quote, i + 1)

    for open_ch, close_ch in (("(", ")"), ("<", ">"), ("[", "]"), ("{", "}")):
        first_open = text.find(open_ch)
        if first_open == -1 or text.find(close_ch, first_open + 1) == -1:
            continue
        stack: list[int] = []
        last_path_hint_idx = -1
        last_space_idx = -1

        for idx in range(first_open, len(text)):
            ch = text[idx]
            if ch in ("\r", "\n"):
                stack.clear()
                last_path_hint_idx = -1
                last_space_idx = -1
                continue
            if ch in ("/", "\\", ":"):
                last_path_hint_idx = idx
            elif ch in (" ", "\t"):
                last_space_idx = idx

            if ch == open_ch:
                stack.append(idx)
            elif ch == close_ch and stack:
                open_pos = stack.pop()
                if (
                    last_path_hint_idx > open_pos
                    and last_space_idx > open_pos
                    and idx > open_pos + 1
                ):
                    if not record_span(text[open_pos + 1 : idx]):
                        return (seen_list, True)

    return (seen_list, False)


def _scan_line_candidates(text: str, on_candidate: Callable[[str], None]) -> None:
    if "/" not in text and "\\" not in text and "%" not in text and ".." not in text:
        return

    next_nl = text.find("\n")
    next_cr = text.find("\r")
    is_multiline = next_nl != -1 or next_cr != -1

    if not is_multiline and ": " not in text and ":\t" not in text:
        return

    line_start = 0
    length = len(text)
    while line_start <= length:
        if next_nl != -1 and next_nl < line_start:
            next_nl = text.find("\n", line_start)
        if next_cr != -1 and next_cr < line_start:
            next_cr = text.find("\r", line_start)

        if next_nl == -1 and next_cr == -1:
            line_end = length
        elif next_nl == -1:
            line_end = next_cr
        elif next_cr == -1:
            line_end = next_nl
        else:
            line_end = next_nl if next_nl < next_cr else next_cr

        if line_end - line_start > 1:
            line = text[line_start:line_end].strip()
            if len(line) > 1:
                colon_idx = line.find(":")
                while colon_idx != -1:
                    next_ch = line[colon_idx + 1] if colon_idx + 1 < len(line) else ""
                    if next_ch in (" ", "\t"):
                        rhs = line[colon_idx + 1 :].strip()
                        if (
                            rhs
                            and not _is_non_file_uri(rhs)
                            and (
                                _has_path_like_hint(rhs)
                                or rhs == ".."
                                or _has_encoded_traversal(rhs)
                            )
                        ):
                            on_candidate(rhs)
                        break
                    colon_idx = line.find(":", colon_idx + 1)

                if (
                    is_multiline
                    and not _is_non_file_uri(line)
                    and (
                        _has_path_like_hint(line)
                        or line == ".."
                        or _has_encoded_traversal(line)
                    )
                ):
                    on_candidate(line)

        if line_end >= length:
            break
        line_start = line_end + 1
        if (
            text[line_end] == "\r"
            and line_start < length
            and text[line_start] == "\n"
        ):
            line_start += 1


def _extract_shell_words(text: str) -> list[str]:
    if (
        '"' not in text
        and "'" not in text
        and "\\ " not in text
        and "\\\t" not in text
    ):
        return []

    words_list: list[str] = []
    words_seen: set[str] = set()
    parts: list[str] = []
    seg_start = -1
    quote = ""

    def record_word(w: str) -> None:
        if w not in words_seen:
            words_seen.add(w)
            words_list.append(w)

    def flush_seg(end: int) -> None:
        nonlocal seg_start
        if seg_start != -1 and end > seg_start:
            parts.append(text[seg_start:end])
        seg_start = -1

    def flush_word(end: int) -> None:
        flush_seg(end)
        if not parts:
            return
        word = parts[0] if len(parts) == 1 else "".join(parts)
        parts.clear()
        if word and (
            _has_path_like_hint(word) or word == ".." or _has_encoded_traversal(word)
        ):
            record_word(word)
            eq_idx = word.find("=")
            if 0 < eq_idx < len(word) - 1:
                rhs = word[eq_idx + 1 :]
                if (
                    _has_path_like_hint(rhs)
                    or rhs == ".."
                    or _has_encoded_traversal(rhs)
                ):
                    record_word(rhs)

    i = 0
    n = len(text)
    shell_seps = frozenset((" ", "\t", ";", "|", "&", "<", ">", "(", ")"))

    while i < n:
        ch = text[i]
        if ch in ("\r", "\n"):
            quote = ""
            flush_word(i)
            i += 1
            continue

        if not quote:
            if ch in shell_seps:
                flush_word(i)
                i += 1
                continue
            if ch in ('"', "'"):
                flush_seg(i)
                quote = ch
                i += 1
                continue
            if ch == "\\" and i + 1 < n and text[i + 1] in (" ", "\t"):
                flush_seg(i)
                parts.append(text[i + 1])
                i += 2
                continue
            if seg_start == -1:
                seg_start = i
            i += 1
            continue

        if quote == '"':
            if ch == '"':
                flush_seg(i)
                quote = ""
                i += 1
                continue
            if ch == "\\" and i + 1 < n and text[i + 1] == '"':
                flush_seg(i)
                parts.append('"')
                i += 2
                continue
            if seg_start == -1:
                seg_start = i
            i += 1
            continue

        if ch == "'":
            flush_seg(i)
            quote = ""
            i += 1
            continue
        if seg_start == -1:
            seg_start = i
        i += 1

    flush_word(n)
    return words_list


def _scan_delimited_tokens(text: str) -> list[str]:
    tokens_list: list[str] = []
    tokens_seen: set[str] = set()
    i = 0
    n = len(text)

    while i < n:
        while i < n and text[i] in _HARD_SPLIT_CHARS:
            i += 1
        start = i
        while i < n and text[i] not in _HARD_SPLIT_CHARS:
            i += 1
        if i - start > 1:
            token = text[start:i]
            if (
                token not in tokens_seen
                and (
                    _has_path_like_hint(token)
                    or token == ".."
                    or _has_encoded_traversal(token)
                )
            ):
                tokens_seen.add(token)
                tokens_list.append(token)

    return tokens_list


def _safe_decode_url_component(text: str) -> str:
    try:
        return _decode_uri_repeatedly(text)
    except Exception:
        def _repl(m: re.Match[str]) -> str:
            seq = m.group(0)
            try:
                return _decode_uri_component_strict(seq)
            except Exception:
                return seq

        try:
            return _PERCENT_HEX_PAIR_RE.sub(_repl, text)
        except Exception:
            return text


def _classify_intact_candidate(
    raw: str,
    field_path: str | None,
    from_url_param: bool = False,
) -> _ExtractedCandidate | None:
    trimmed = raw.strip()
    if not trimmed or _is_non_file_uri(trimmed):
        return None
    if _FILE_SCHEME_RE.match(trimmed) is not None:
        return _ExtractedCandidate(
            raw=trimmed,
            source="url_param_file_uri" if from_url_param else "quoted_file_uri",
            strict=True,
            field_path=field_path,
        )
    if trimmed.startswith("~/") or trimmed.startswith("~\\"):
        return _ExtractedCandidate(
            raw=trimmed,
            source="url_param_tilde_path" if from_url_param else "quoted_tilde_path",
            strict=True,
            field_path=field_path,
        )
    if _is_windows_drive_path(trimmed) or _is_unc_path(trimmed):
        return _ExtractedCandidate(
            raw=trimmed,
            source=(
                "url_param_windows_path" if from_url_param else "quoted_windows_path"
            ),
            strict=True,
            field_path=field_path,
        )
    if _has_encoded_traversal(trimmed):
        return _ExtractedCandidate(
            raw=trimmed,
            source=(
                "url_param_encoded_path" if from_url_param else "quoted_encoded_path"
            ),
            strict=True,
            field_path=field_path,
        )
    if trimmed == ".." or _has_dot_dot_segment(trimmed):
        return _ExtractedCandidate(
            raw=trimmed,
            source=(
                "url_param_traversal_path"
                if from_url_param
                else "quoted_traversal_path"
            ),
            strict=True,
            field_path=field_path,
        )
    if trimmed.startswith("/"):
        if len(trimmed) <= 1 or _SLASH_ONLY_RE.match(trimmed) is not None:
            return None
        return _ExtractedCandidate(
            raw=trimmed,
            source="url_param_posix_path" if from_url_param else "quoted_posix_path",
            strict=False,
            field_path=field_path,
        )
    if "/" in trimmed or "\\" in trimmed:
        if _starts_with_non_file_uri_scheme(trimmed):
            return None
        return _ExtractedCandidate(
            raw=trimmed,
            source="embedded_relative_path",
            strict=False,
            field_path=field_path,
        )
    return None


def _extract_paths_from_non_file_url(
    raw_url: str,
    field_path: str | None,
    url_depth: int,
) -> list[_ExtractedCandidate]:
    raw_parts: list[str] = []
    raw_seen: set[str] = set()

    def add_raw(s: str) -> None:
        if s not in raw_seen:
            raw_seen.add(s)
            raw_parts.append(s)

    def add_param_text(raw_segment: str, plus_as_space: bool) -> None:
        seg = raw_segment.strip()
        if not seg:
            return
        add_raw(seg)
        with_spaces = seg.replace("+", " ") if plus_as_space else seg
        if with_spaces != seg:
            add_raw(with_spaces)
        decoded = _safe_decode_url_component(seg)
        if decoded != seg:
            add_raw(decoded)
        if plus_as_space:
            decoded_plus = _safe_decode_url_component(with_spaces)
            if decoded_plus != decoded:
                add_raw(decoded_plus)

    def inspect_query_string(query: str) -> None:
        if not query:
            return
        if "&" not in query and "=" not in query:
            add_param_text(query, True)
            return
        for pair in query.split("&"):
            if not pair:
                continue
            eq_idx = pair.find("=")
            if eq_idx == -1:
                add_param_text(pair, True)
            else:
                add_param_text(pair[:eq_idx], True)
                add_param_text(pair[eq_idx + 1 :], True)

    def inspect_fragment(fragment: str) -> None:
        if not fragment:
            return
        add_param_text(fragment, False)
        if "&" in fragment or "=" in fragment:
            for pair in fragment.split("&"):
                if not pair:
                    continue
                eq_idx = pair.find("=")
                if eq_idx == -1:
                    add_param_text(pair, False)
                else:
                    add_param_text(pair[:eq_idx], False)
                    add_param_text(pair[eq_idx + 1 :], False)

    hash_idx = raw_url.find("#")
    without_hash = raw_url[:hash_idx] if hash_idx >= 0 else raw_url
    if hash_idx >= 0 and hash_idx + 1 < len(raw_url):
        inspect_fragment(raw_url[hash_idx + 1 :])
    q_idx = without_hash.find("?")
    if q_idx >= 0 and q_idx + 1 < len(without_hash):
        inspect_query_string(without_hash[q_idx + 1 :])

    out: list[_ExtractedCandidate] = []
    for part in raw_parts:
        if (
            ("/" in part or "\\" in part or _FILE_SCHEME_RE.match(part) is not None)
            and not _is_non_file_uri(part)
        ):
            intact = _classify_intact_candidate(part, field_path, True)
            if intact is not None:
                out.append(intact)
        out.extend(_extract_paths_from_string(part, field_path, False, url_depth, True))
    return out


def _extract_paths_from_string(
    text: str,
    field_path: str | None,
    under_path_key: bool,
    url_depth: int = 0,
    from_url_param: bool = False,
) -> list[_ExtractedCandidate]:
    candidates: list[_ExtractedCandidate] = []
    by_raw: dict[str, int] = {}

    def add_candidate(cand: _ExtractedCandidate) -> None:
        existing_idx = by_raw.get(cand.raw)
        if existing_idx is not None:
            if cand.strict and not candidates[existing_idx].strict:
                candidates[existing_idx] = cand
            return
        by_raw[cand.raw] = len(candidates)
        candidates.append(cand)

    trimmed = text.strip()
    if not trimmed:
        return candidates

    if under_path_key and not _starts_with_non_file_uri_scheme(trimmed):
        add_candidate(
            _ExtractedCandidate(
                raw=trimmed,
                source="path_key",
                strict=True,
                field_path=field_path,
            )
        )
        if _UNDER_PATH_CONTINUE_RE.search(trimmed) is None:
            return candidates

    if (
        not under_path_key
        and not from_url_param
        and _STANDALONE_SKIP_DELIM_RE.search(trimmed) is None
        and not _starts_with_non_file_uri_scheme(trimmed)
        and (
            _FILE_SCHEME_RE.match(trimmed) is not None
            or trimmed.startswith("~/")
            or trimmed.startswith("~\\")
            or _is_windows_drive_path(trimmed)
            or _is_unc_path(trimmed)
            or trimmed == ".."
            or _has_dot_dot_segment(trimmed)
            or _has_encoded_traversal(trimmed)
            or _STANDALONE_POSIX_MULTI_RE.match(trimmed) is not None
        )
    ):
        add_candidate(
            _ExtractedCandidate(
                raw=trimmed,
                source="standalone_path",
                strict=True,
                field_path=field_path,
            )
        )
        return candidates

    def add_token_variants(raw_token: str) -> None:
        variants_list: list[str] = []
        variants_seen: set[str] = set()

        def record_variant(v: str) -> None:
            if v and v not in variants_seen:
                variants_seen.add(v)
                variants_list.append(v)

        record_variant(_strip_trailing_punctuation(raw_token, False))
        record_variant(
            _strip_trailing_punctuation(_strip_leading_delimiters(raw_token), True)
        )

        for v in list(variants_list):
            if (
                ":" in v
                and not _is_windows_drive_path(v)
                and _FILE_SCHEME_RE.match(v) is None
            ):
                parts = v.split(":")
                idx = 0
                while idx < len(parts):
                    part = parts[idx]
                    nxt = parts[idx + 1] if idx + 1 < len(parts) else None
                    if (
                        len(part) == 1
                        and _is_ascii_letter(part)
                        and nxt is not None
                        and (nxt.startswith("\\") or nxt.startswith("/"))
                    ):
                        win_cand = f"{part}:{nxt}"
                        record_variant(_strip_trailing_punctuation(win_cand, False))
                        record_variant(_strip_trailing_punctuation(win_cand, True))
                        idx += 2
                        continue
                    if (
                        idx > 0
                        and part
                        and (
                            _has_path_like_hint(part)
                            or part == ".."
                            or _has_encoded_traversal(part)
                        )
                    ):
                        record_variant(_strip_trailing_punctuation(part, False))
                        record_variant(
                            _strip_trailing_punctuation(
                                _strip_leading_delimiters(part), True
                            )
                        )
                    idx += 1

        for v in variants_list:
            cand = _classify_intact_candidate(v, field_path, from_url_param)
            if cand is not None:
                add_candidate(cand)

    if (
        not under_path_key
        and not from_url_param
        and "\r" not in trimmed
        and "\n" not in trimmed
        and (
            _has_path_like_hint(trimmed)
            or _has_encoded_traversal(trimmed)
            or trimmed == ".."
        )
    ):
        add_token_variants(trimmed)

    delimited_spans, overflowed = _extract_delimited_spans(text)
    if overflowed:
        safe_fp = _sanitize_path_for_output(field_path or "payload")
        add_candidate(
            _ExtractedCandidate(
                raw="",
                source="extract_limit_exceeded",
                strict=True,
                field_path=field_path,
                fail_closed_reason=f'Payload exceeded maximum inspectable delimited path spans ({_MAX_DELIMITED_PATH_SPANS}) at "{safe_fp}" (fail-closed)',
            )
        )
        return candidates

    for span in delimited_spans:
        add_token_variants(span)

    _scan_line_candidates(text, add_token_variants)

    mask_spans: list[tuple[int, int]] = []
    for match in _FILE_URI_SCAN_RE.finditer(text):
        start, end = match.span()
        mask_spans.append((start, end))
        cleaned = _strip_trailing_punctuation(match.group(0), True)
        if cleaned:
            add_candidate(
                _ExtractedCandidate(
                    raw=cleaned,
                    source="embedded_file_uri",
                    strict=True,
                    field_path=field_path,
                )
            )

    non_file_urls = _find_non_file_url_spans(text)
    for url_start, url_end, url_raw in non_file_urls:
        mask_spans.append((url_start, url_end))
        if url_depth < _MAX_URL_INSPECT_DEPTH:
            cleaned_url = _strip_trailing_punctuation(url_raw, True)
            if cleaned_url:
                for url_cand in _extract_paths_from_non_file_url(
                    cleaned_url, field_path, url_depth + 1
                ):
                    add_candidate(url_cand)

    masked_text = _mask_spans_with_spaces(text, mask_spans)

    for word in _extract_shell_words(masked_text):
        add_token_variants(word)

    for token in _scan_delimited_tokens(masked_text):
        add_token_variants(token)

    return candidates


def _has_existing_filesystem_anchor(resolved_path: str) -> bool:
    if os.path.exists(resolved_path):
        return True
    parent = os.path.dirname(resolved_path)
    if parent and parent != resolved_path and parent not in ("/", os.sep):
        return os.path.exists(parent)
    return False


def check_lane_isolation(
    input_val: LaneCheckInput | Mapping[str, Any] | None,
    options: LaneIsolationPolicyOptions | Mapping[str, Any] | None,
) -> LaneCheckResult:
    """Evaluate a request against the fail-closed Repo-Lane & Sink Isolation policy.

    Guarantees:
    - Never raises on policy/config/path failures; always returns a structured `LaneCheckResult`.
    - Missing/malformed policy or `stack.yaml` -> `LANE_POLICY_INVALID_FAIL_CLOSED`.
    - Denied root, denied lane, denied `.git` worktree/alternates/remote, or symlink/traversal escape -> `LANE_ISOLATION_DENIED`.
    - Path outside all allowed lanes or missing verifiable context -> `LANE_UNRESOLVED_FAIL_CLOSED`.
    """
    res = _check_lane_isolation_core(input_val, options)
    if not res.allowed and res.recovery_hint is None:
        return dataclasses.replace(
            res,
            recovery_hint=resolve_recovery_hint(
                category="lane", reason=res.code, rule_id=res.code
            ),
        )
    return res


def _check_lane_isolation_core(
    input_val: LaneCheckInput | Mapping[str, Any] | None,
    options: LaneIsolationPolicyOptions | Mapping[str, Any] | None,
) -> LaneCheckResult:
    if options is None:
        return LaneCheckResult(
            allowed=False,
            code="LANE_POLICY_INVALID_FAIL_CLOSED",
            reason="Lane isolation policy options must be an object",
            sink="",
            restricted_sink=True,
        )
    try:
        inp = coerce_lane_check_input(input_val)
        opts = coerce_lane_isolation_policy_options(options)
    except Exception as err:
        return LaneCheckResult(
            allowed=False,
            code="LANE_POLICY_INVALID_FAIL_CLOSED",
            reason=str(err),
            sink="",
            restricted_sink=True,
        )

    ok_pol, policy, sink, restricted_sink, denial = _resolve_effective_policy(
        inp.sink, opts
    )
    if not ok_pol or denial is not None:
        assert denial is not None
        return denial

    if not restricted_sink or policy is None:
        return LaneCheckResult(
            allowed=True,
            sink=sink,
            restricted_sink=False,
        )

    safe_sink_for_reason = _sanitize_path_for_output(sink)

    anchored_cwd: str | None = None
    if inp.cwd is not None:
        cwd_canon = _canonicalize_lane_path_variants(
            inp.cwd,
            base_dir=policy.explicit_request_base_dir,
            home_dir=policy.home_dir,
            denied_roots=policy.denied_roots,
            case_insensitive_denied=policy.case_insensitive_denied,
        )
        if not cwd_canon.ok or not cwd_canon.values:
            return LaneCheckResult(
                allowed=False,
                code=cwd_canon.code,
                reason=cwd_canon.reason,
                sink=sink,
                restricted_sink=True,
                matched_path=_sanitize_path_for_output(str(inp.cwd)),
            )
        anchored_cwd = cwd_canon.values[0].resolved_path

    anchored_repo_path: str | None = None
    if inp.repo_path is not None:
        repo_canon = _canonicalize_lane_path_variants(
            inp.repo_path,
            base_dir=anchored_cwd or policy.explicit_request_base_dir,
            home_dir=policy.home_dir,
            denied_roots=policy.denied_roots,
            case_insensitive_denied=policy.case_insensitive_denied,
        )
        if not repo_canon.ok or not repo_canon.values:
            return LaneCheckResult(
                allowed=False,
                code=repo_canon.code,
                reason=repo_canon.reason,
                sink=sink,
                restricted_sink=True,
                matched_path=_sanitize_path_for_output(str(inp.repo_path)),
            )
        anchored_repo_path = repo_canon.values[0].resolved_path

    effective_base_dir = (
        anchored_cwd or anchored_repo_path or policy.explicit_request_base_dir
    )

    claimed_lane: str | None = None
    if inp.lane is not None:
        if not isinstance(inp.lane, str):
            return LaneCheckResult(
                allowed=False,
                code="LANE_UNRESOLVED_FAIL_CLOSED",
                reason="Invalid non-string lane label cannot be verified",
                sink=sink,
                restricted_sink=True,
            )
        raw_lane = inp.lane.strip()
        normalized_lane = raw_lane.lower()
        safe_lane_label = _sanitize_path_for_output(raw_lane)
        if not normalized_lane:
            return LaneCheckResult(
                allowed=False,
                code="LANE_UNRESOLVED_FAIL_CLOSED",
                reason="Empty lane label cannot be verified",
                sink=sink,
                restricted_sink=True,
            )
        if normalized_lane in policy.denied_lanes:
            return LaneCheckResult(
                allowed=False,
                code="LANE_ISOLATION_DENIED",
                reason=f'Lane "{safe_lane_label}" is denied for restricted sink "{safe_sink_for_reason}"',
                sink=sink,
                restricted_sink=True,
            )
        if (
            policy.allowed_lanes is not None
            and normalized_lane not in policy.allowed_lanes
        ):
            return LaneCheckResult(
                allowed=False,
                code="LANE_UNRESOLVED_FAIL_CLOSED",
                reason=f'Lane "{safe_lane_label}" is not in allowedLanes for restricted sink "{safe_sink_for_reason}"',
                sink=sink,
                restricted_sink=True,
            )
        claimed_lane = normalized_lane

    candidates: list[_ExtractedCandidate] = []
    lane_labels_found: list[tuple[str, str, str]] = []
    max_depth_exceeded_field: str | None = None

    if inp.cwd is not None:
        candidates.append(
            _ExtractedCandidate(
                raw=inp.cwd,
                source="cwd",
                strict=True,
                field_path="cwd",
                base_dir_override=policy.explicit_request_base_dir,
            )
        )
    if inp.repo_path is not None:
        candidates.append(
            _ExtractedCandidate(
                raw=inp.repo_path,
                source="repoPath",
                strict=True,
                field_path="repoPath",
                base_dir_override=anchored_cwd or policy.explicit_request_base_dir,
            )
        )
    if inp.paths is not None:
        if isinstance(inp.paths, (str, bytes)) or not isinstance(inp.paths, Sequence):
            return LaneCheckResult(
                allowed=False,
                code="LANE_UNRESOLVED_FAIL_CLOSED",
                reason='Invalid "paths" input (expected sequence of strings)',
                sink=sink,
                restricted_sink=True,
            )
        for idx, p in enumerate(inp.paths):
            coerced_p = (
                _coerce_optional_fspath(p) if isinstance(p, os.PathLike) else p
            )
            candidates.append(
                _ExtractedCandidate(
                    raw=coerced_p,  # type: ignore[arg-type]
                    source="paths",
                    strict=True,
                    field_path=f"paths[{idx}]",
                    fail_closed_reason=(
                        "Undecodable bytes path in os.PathLike (fail-closed)"
                        if isinstance(p, os.PathLike) and coerced_p == "\x00"
                        else None
                    ),
                )
            )

    if inp.payload is not _UNSET and inp.payload is not None:
        seen_plain: set[int] = set()
        seen_under_path_key: set[int] = set()
        keepalive: list[Any] = []

        def walk(
            node: Any, field_path: str, under_path_key: bool, depth: int
        ) -> None:
            nonlocal max_depth_exceeded_field
            if max_depth_exceeded_field is not None:
                return

            if isinstance(node, str):
                candidates.extend(
                    _extract_paths_from_string(
                        node, field_path or "payload", under_path_key
                    )
                )
                return

            if isinstance(node, os.PathLike):
                try:
                    fsp = os.fspath(node)
                except Exception:
                    candidates.append(
                        _ExtractedCandidate(
                            raw="<invalid-pathlike>",
                            source="pathlike_error",
                            strict=True,
                            field_path=field_path or "payload",
                            fail_closed_reason="Invalid os.PathLike object in payload (fail-closed)",
                        )
                    )
                    return
                if isinstance(fsp, bytes):
                    try:
                        fsp_str = fsp.decode("utf-8", errors="strict")
                    except UnicodeDecodeError:
                        candidates.append(
                            _ExtractedCandidate(
                                raw="<undecodable-bytes-path>",
                                source="pathlike_bytes_error",
                                strict=True,
                                field_path=field_path or "payload",
                                fail_closed_reason="Undecodable bytes path in os.PathLike (fail-closed)",
                            )
                        )
                        return
                elif isinstance(fsp, str):
                    fsp_str = fsp
                else:
                    candidates.append(
                        _ExtractedCandidate(
                            raw="<invalid-fspath>",
                            source="pathlike_type_error",
                            strict=True,
                            field_path=field_path or "payload",
                            fail_closed_reason="Invalid os.fspath return type (fail-closed)",
                        )
                    )
                    return

                if not fsp_str.strip():
                    candidates.append(
                        _ExtractedCandidate(
                            raw=fsp_str,
                            source="pathlike_empty",
                            strict=True,
                            field_path=field_path or "payload",
                        )
                    )
                else:
                    candidates.extend(
                        _extract_paths_from_string(
                            fsp_str, field_path or "payload", True
                        )
                    )
                return

            if node is None or isinstance(
                node, (bool, int, float, complex, bytes, bytearray, memoryview)
            ):
                return
            if isinstance(node, _SKIP_OBJECT_TYPES):
                return

            is_mapping = isinstance(node, collections.abc.Mapping)
            is_seq = isinstance(
                node, (list, tuple, set, frozenset, collections.abc.Sequence)
            )
            is_custom_obj = (
                not is_mapping
                and not is_seq
                and (
                    (dataclasses.is_dataclass(node) and not isinstance(node, type))
                    or _get_instance_dict(node) is not None
                    or _safe_get_model_dump(node) is not None
                    or isinstance(getattr(type(node), "model_fields", None), Mapping)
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

            if depth > policy.max_depth:
                max_depth_exceeded_field = field_path or "payload"
                return

            obj_id = id(node)
            if under_path_key:
                if obj_id in seen_under_path_key:
                    return
                seen_under_path_key.add(obj_id)
            else:
                if obj_id in seen_plain or obj_id in seen_under_path_key:
                    return
                seen_plain.add(obj_id)
            keepalive.append(node)

            if is_mapping:
                for raw_k, val in node.items():
                    key = str(raw_k)
                    child_path = f"{field_path}.{key}" if field_path else key
                    candidates.extend(
                        _extract_paths_from_string(key, f"{child_path}[key]", False)
                    )
                    if (
                        _is_lane_like_key(key)
                        and isinstance(val, str)
                        and val.strip()
                    ):
                        raw_l = val.strip()
                        lane_labels_found.append((raw_l.lower(), raw_l, child_path))
                    child_path_like = under_path_key or _is_path_like_key(key)
                    walk(val, child_path, child_path_like, depth + 1)
                return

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
                        candidates.extend(
                            _extract_paths_from_string(
                                fname, f"{child_path}[key]", False
                            )
                        )
                        if (
                            _is_lane_like_key(fname)
                            and isinstance(item, str)
                            and item.strip()
                        ):
                            raw_l = item.strip()
                            lane_labels_found.append(
                                (raw_l.lower(), raw_l, child_path)
                            )
                        child_path_like = under_path_key or _is_path_like_key(fname)
                        walk(item, child_path, child_path_like, depth + 1)
                    return

                for idx, item in enumerate(node):
                    child_path = f"{field_path}[{idx}]" if field_path else f"[{idx}]"
                    walk(item, child_path, under_path_key, depth + 1)
                return

            for attr_name, attr_val in _iter_object_attributes(node):
                child_path = f"{field_path}.{attr_name}" if field_path else attr_name
                candidates.extend(
                    _extract_paths_from_string(
                        attr_name, f"{child_path}[key]", False
                    )
                )
                if (
                    _is_lane_like_key(attr_name)
                    and isinstance(attr_val, str)
                    and attr_val.strip()
                ):
                    raw_l = attr_val.strip()
                    lane_labels_found.append((raw_l.lower(), raw_l, child_path))
                child_path_like = under_path_key or _is_path_like_key(attr_name)
                walk(attr_val, child_path, child_path_like, depth + 1)

        walk(inp.payload, "", False, 0)

    if max_depth_exceeded_field is not None:
        safe_field = _sanitize_path_for_output(max_depth_exceeded_field)
        return LaneCheckResult(
            allowed=False,
            code="LANE_ISOLATION_DENIED",
            reason=f'Payload nesting exceeded maxDepth ({policy.max_depth}) at "{safe_field}" (fail-closed)',
            sink=sink,
            restricted_sink=True,
        )

    for found_lane, found_raw_lane, found_field in lane_labels_found:
        safe_lane = _sanitize_path_for_output(found_raw_lane)
        safe_fp = _sanitize_path_for_output(found_field)
        if found_lane in policy.denied_lanes:
            return LaneCheckResult(
                allowed=False,
                code="LANE_ISOLATION_DENIED",
                reason=f'Payload field "{safe_fp}" references denied lane "{safe_lane}" for restricted sink "{safe_sink_for_reason}"',
                sink=sink,
                restricted_sink=True,
            )
        if (
            policy.allowed_lanes is not None
            and found_lane not in policy.allowed_lanes
        ):
            return LaneCheckResult(
                allowed=False,
                code="LANE_UNRESOLVED_FAIL_CLOSED",
                reason=f'Payload field "{safe_fp}" references unapproved lane "{safe_lane}" for restricted sink "{safe_sink_for_reason}"',
                sink=sink,
                restricted_sink=True,
            )

    evaluated_paths: list[str] = []
    resolved_lanes: list[str] = []
    resolved_lanes_seen: set[str] = set()
    git_dir_cache: dict[str, _GitDirInspection] = {}

    def record_lane(lane_name: str) -> None:
        if lane_name not in resolved_lanes_seen:
            resolved_lanes_seen.add(lane_name)
            resolved_lanes.append(lane_name)

    resolved_effective_base_dir: str | None = None
    if effective_base_dir:
        try:
            resolved_effective_base_dir = _strip_trailing_separators(
                resolve_path_symlink_safe(effective_base_dir)
            )
        except Exception:
            resolved_effective_base_dir = effective_base_dir

    for candidate in candidates:
        if candidate.fail_closed_reason:
            return LaneCheckResult(
                allowed=False,
                code="LANE_ISOLATION_DENIED",
                reason=candidate.fail_closed_reason,
                sink=sink,
                restricted_sink=True,
            )

        candidate_base = (
            candidate.base_dir_override
            if candidate.source in ("cwd", "repoPath")
            else effective_base_dir
        )

        if (
            not candidate.strict
            and candidate.source == "embedded_relative_path"
            and not candidate_base
        ):
            continue

        multi_canon = _canonicalize_lane_path_variants(
            candidate.raw,
            base_dir=candidate_base,
            home_dir=policy.home_dir,
            denied_roots=policy.denied_roots,
            case_insensitive_denied=policy.case_insensitive_denied,
        )
        if not multi_canon.ok:
            return LaneCheckResult(
                allowed=False,
                code=multi_canon.code,
                reason=multi_canon.reason,
                sink=sink,
                restricted_sink=True,
                matched_path=_sanitize_path_for_output(str(candidate.raw)),
            )

        for entry_canon in multi_canon.values:
            lexical_path = entry_canon.lexical_path
            resolved_path = entry_canon.resolved_path

            # 3a. IMMUTABLE DENY PRECEDENCE: check BOTH symlink-resolved and lexical paths!
            for denied in policy.denied_roots:
                if (
                    _is_inside_root(
                        resolved_path,
                        denied.resolved_root,
                        policy.case_insensitive_denied,
                    )
                    or _is_inside_root(
                        lexical_path,
                        denied.lexical_root,
                        policy.case_insensitive_denied,
                    )
                    or _is_inside_root(
                        lexical_path,
                        denied.resolved_root,
                        policy.case_insensitive_denied,
                    )
                    or _is_inside_root(
                        resolved_path,
                        denied.lexical_root,
                        policy.case_insensitive_denied,
                    )
                ):
                    lane_hint = (
                        f' (lane "{_sanitize_path_for_output(denied.lane)}")'
                        if denied.lane
                        else ""
                    )
                    return LaneCheckResult(
                        allowed=False,
                        code="LANE_ISOLATION_DENIED",
                        reason=f'Path resolves inside denied lane root{lane_hint} for restricted sink "{safe_sink_for_reason}"',
                        sink=sink,
                        restricted_sink=True,
                        matched_path=_sanitize_path_for_output(resolved_path),
                    )

            # 3a-git. Dynamic .git worktree, alternates, and remote ancestor deny checks!
            git_ancestry = _inspect_git_ancestry(
                resolved_path, policy.home_dir, git_dir_cache
            )
            if git_ancestry.error_reason is not None:
                return LaneCheckResult(
                    allowed=False,
                    code="LANE_ISOLATION_DENIED",
                    reason=git_ancestry.error_reason,
                    sink=sink,
                    restricted_sink=True,
                    matched_path=_sanitize_path_for_output(resolved_path),
                )
            for assoc_git_path in git_ancestry.associated_paths:
                for denied in policy.denied_roots:
                    if _is_inside_root(
                        assoc_git_path,
                        denied.resolved_root,
                        policy.case_insensitive_denied,
                    ) or _is_inside_root(
                        assoc_git_path,
                        denied.lexical_root,
                        policy.case_insensitive_denied,
                    ):
                        lane_hint = (
                            f' (lane "{_sanitize_path_for_output(denied.lane)}")'
                            if denied.lane
                            else ""
                        )
                        return LaneCheckResult(
                            allowed=False,
                            code="LANE_ISOLATION_DENIED",
                            reason=f'Git worktree or repository ancestry resolves inside denied lane root{lane_hint} for restricted sink "{safe_sink_for_reason}"',
                            sink=sink,
                            restricted_sink=True,
                            matched_path=_sanitize_path_for_output(resolved_path),
                        )
            if policy.denied_remotes and git_ancestry.remotes:
                for rem in git_ancestry.remotes:
                    if _matches_remote_pattern(rem, policy.denied_remotes):
                        return LaneCheckResult(
                            allowed=False,
                            code="LANE_ISOLATION_DENIED",
                            reason=f'Git repository remote matches denied remote policy for restricted sink "{safe_sink_for_reason}"',
                            sink=sink,
                            restricted_sink=True,
                            matched_path=_sanitize_path_for_output(resolved_path),
                        )

            is_relative_embedded = candidate.source == "embedded_relative_path"
            normalized_lexical_for_base = (
                resolved_effective_base_dir + lexical_path[len(candidate_base) :]
                if (
                    is_relative_embedded
                    and candidate_base
                    and resolved_effective_base_dir
                    and candidate_base != resolved_effective_base_dir
                    and lexical_path.startswith(candidate_base + os.sep)
                )
                else lexical_path
            )
            redirected_by_symlink = resolved_path != normalized_lexical_for_base
            should_enforce_allowed = (
                candidate.strict
                or git_ancestry.has_git_anchor
                or _has_existing_filesystem_anchor(resolved_path)
                or redirected_by_symlink
                or (
                    not is_relative_embedded
                    and any(
                        _is_inside_root(
                            resolved_path, parent, policy.case_insensitive_denied
                        )
                        for parent in policy.known_root_parents
                    )
                )
            )

            if not should_enforce_allowed:
                continue

            evaluated_paths.append(resolved_path)

            if (
                policy.allowed_remotes is not None
                and git_ancestry.remotes
                and not all(
                    _matches_remote_pattern(rem, policy.allowed_remotes)
                    for rem in git_ancestry.remotes
                )
            ):
                return LaneCheckResult(
                    allowed=False,
                    code="LANE_UNRESOLVED_FAIL_CLOSED",
                    reason=f'Git repository remote is not in allowedRemotes for restricted sink "{safe_sink_for_reason}"',
                    sink=sink,
                    restricted_sink=True,
                    matched_path=_sanitize_path_for_output(resolved_path),
                )

            matched_allowed = next(
                (
                    entry
                    for entry in policy.allowed_roots
                    if _is_inside_root(resolved_path, entry.resolved_root, False)
                ),
                None,
            )
            if matched_allowed is None and git_ancestry.verified_worktree_repo_roots:
                for wt_repo_root in git_ancestry.verified_worktree_repo_roots:
                    matched_allowed = next(
                        (
                            entry
                            for entry in policy.allowed_roots
                            if _is_inside_root(wt_repo_root, entry.resolved_root, False)
                        ),
                        None,
                    )
                    if matched_allowed is not None:
                        break

            if matched_allowed is None:
                return LaneCheckResult(
                    allowed=False,
                    code="LANE_UNRESOLVED_FAIL_CLOSED",
                    reason=f'Path cannot be resolved into any explicitly allowed lane for restricted sink "{safe_sink_for_reason}"',
                    sink=sink,
                    restricted_sink=True,
                    matched_path=_sanitize_path_for_output(resolved_path),
                )

            record_lane(matched_allowed.lane)

    if policy.require_context and not evaluated_paths:
        if (
            claimed_lane
            and policy.allowed_lanes is not None
            and claimed_lane in policy.allowed_lanes
            and not policy.allowed_roots
        ):
            record_lane(claimed_lane)
        else:
            return LaneCheckResult(
                allowed=False,
                code="LANE_UNRESOLVED_FAIL_CLOSED",
                reason=f'No verifiable path or repository lane context provided for restricted sink "{safe_sink_for_reason}"',
                sink=sink,
                restricted_sink=True,
            )

    if policy.require_context and not policy.allowed_roots and not resolved_lanes:
        return LaneCheckResult(
            allowed=False,
            code="LANE_POLICY_INVALID_FAIL_CLOSED",
            reason=f'No allowed lane roots are configured for restricted sink "{safe_sink_for_reason}"',
            sink=sink,
            restricted_sink=True,
        )

    primary_lane = resolved_lanes[0] if resolved_lanes else claimed_lane

    return LaneCheckResult(
        allowed=True,
        sink=sink,
        restricted_sink=True,
        resolved_lane=primary_lane,
        evaluated_paths=tuple(evaluated_paths),
    )


def assert_lane_isolation(
    input_val: LaneCheckInput | Mapping[str, Any] | None,
    options: LaneIsolationPolicyOptions | Mapping[str, Any] | None,
) -> LaneCheckResult:
    """Enforce fail-closed repo-lane isolation and raise `LaneIsolationError` on denial."""
    result = check_lane_isolation(input_val, options)
    if not result.allowed:
        raise LaneIsolationError(result)
    return result


def resolve_request_sink(
    policy: LaneIsolationPolicyOptions | Mapping[str, Any],
    context: Mapping[str, Any],
) -> str | None:
    """Resolve the target sink identifier for an MCP request via `resolve_sink`, `tool_sink_map`, or `sink`."""
    opts = coerce_lane_isolation_policy_options(policy)
    if opts.resolve_sink is not None:
        try:
            dynamic_sink = opts.resolve_sink(context)
            if dynamic_sink is not None:
                if not isinstance(dynamic_sink, str):
                    return ""
                trimmed = _trim_ascii_spaces(dynamic_sink)
                return trimmed if trimmed else ""
        except Exception:
            return ""

    if opts.tool_sink_map is not None:
        method = context.get("method")
        tool_name = _pick_field(context, "tool_name", "toolName", None)
        match_target = tool_name if method == "tools/call" else method
        if isinstance(match_target, str) and match_target:
            for pattern, mapped_sink in opts.tool_sink_map.items():
                if tool_glob_to_regex(pattern).search(match_target) is not None:
                    return mapped_sink

    return opts.sink


def build_lane_check_input_from_mcp(
    sink: str | None,
    method: str,
    params: Mapping[str, Any] | None = None,
    raw_args: Any = _UNSET,
) -> LaneCheckInput:
    """Extract `LaneCheckInput` from an MCP tool/resource/prompt/response payload."""
    if method in ("resources/read", "resources/subscribe", "resources/unsubscribe"):
        uri = (
            params.get("uri")
            if params is not None and isinstance(params.get("uri"), str)
            else None
        )
        return LaneCheckInput(
            sink=sink,
            paths=(uri,) if uri is not None else None,
            payload=params if params is not None else _UNSET,
        )

    if params is not None and raw_args is not _UNSET:
        payload: Any = {**params, "arguments": raw_args}
    elif params is not None:
        payload = params
    else:
        payload = raw_args

    if raw_args is not _UNSET:
        arg_source: Any = raw_args
    elif params is not None and isinstance(params.get("arguments"), Mapping):
        arg_source = params["arguments"]
    elif params is not None and isinstance(params.get("result"), Mapping):
        arg_source = params["result"]
    else:
        arg_source = params

    def extract_field(keys: Sequence[str]) -> str | None:
        for source in (arg_source, params):
            if isinstance(source, Mapping):
                for k in keys:
                    val = source.get(k)
                    coerced = _coerce_optional_fspath(val)
                    if coerced is not None:
                        return coerced
            elif (
                source is not None
                and source is not _UNSET
                and not isinstance(
                    source,
                    (str, bytes, bytearray, memoryview, Sequence, set, frozenset),
                )
                and not isinstance(source, _SKIP_OBJECT_TYPES)
            ):
                for k in keys:
                    if hasattr(source, k):
                        try:
                            val = getattr(source, k)
                        except Exception:
                            continue
                        coerced = _coerce_optional_fspath(val)
                        if coerced is not None:
                            return coerced
        return None

    cwd = extract_field(("cwd", "workdir", "workingDir", "working_dir"))
    repo_path = extract_field(("repoPath", "repo_path"))
    lane = extract_field(("lane",))

    return LaneCheckInput(
        sink=sink,
        cwd=cwd,
        repo_path=repo_path,
        lane=lane,
        payload=payload,
    )


class LaneGuard:
    """Reusable fail-closed lane isolation guard with sync/async `wrap_sink_handler`."""

    def __init__(
        self, policy: LaneIsolationPolicyOptions | Mapping[str, Any]
    ) -> None:
        self._policy = coerce_lane_isolation_policy_options(policy)

    def check(
        self, input_val: LaneCheckInput | Mapping[str, Any] | None
    ) -> LaneCheckResult:
        return check_lane_isolation(input_val, self._policy)

    def assert_isolation(
        self, input_val: LaneCheckInput | Mapping[str, Any] | None
    ) -> LaneCheckResult:
        return assert_lane_isolation(input_val, self._policy)

    # Alias matching TS `guard.assert(input)`
    assert_ = assert_isolation

    def wrap_sink_handler(
        self,
        sink: str,
        handler: Callable[..., Any],
        extract_input: Callable[[Any], LaneCheckInput | Mapping[str, Any]] | None = None,
    ) -> Callable[..., Any]:
        """Wrap a sync or async sink handler, guaranteeing zero upstream calls on denial."""

        def _build_input(call_args: tuple[Any, ...], call_kwargs: dict[str, Any]) -> LaneCheckInput:
            if len(call_args) == 1 and not call_kwargs:
                single_arg = call_args[0]
            elif not call_args and call_kwargs:
                single_arg = call_kwargs
            elif not call_args and not call_kwargs:
                single_arg = _UNSET
            else:
                single_arg = {"args": call_args, "kwargs": call_kwargs}

            if extract_input is not None:
                extracted = coerce_lane_check_input(
                    extract_input(None if single_arg is _UNSET else single_arg)
                )
                return LaneCheckInput(
                    sink=sink,
                    cwd=extracted.cwd,
                    repo_path=extracted.repo_path,
                    lane=extracted.lane,
                    paths=extracted.paths,
                    payload=extracted.payload,
                )
            return build_lane_check_input_from_mcp(
                sink, "tools/call", None, single_arg
            )

        if inspect.iscoroutinefunction(handler):

            @functools.wraps(handler)
            async def _async_wrapped(*args: Any, **kwargs: Any) -> Any:
                lane_inp = _build_input(args, kwargs)
                assert_lane_isolation(lane_inp, self._policy)
                return await handler(*args, **kwargs)

            return _async_wrapped

        @functools.wraps(handler)
        def _sync_wrapped(*args: Any, **kwargs: Any) -> Any:
            lane_inp = _build_input(args, kwargs)
            assert_lane_isolation(lane_inp, self._policy)
            return handler(*args, **kwargs)

        return _sync_wrapped


def create_lane_guard(
    policy: LaneIsolationPolicyOptions | Mapping[str, Any],
) -> LaneGuard:
    """Create a reusable lane isolation guard bound to `policy`."""
    return LaneGuard(policy)
