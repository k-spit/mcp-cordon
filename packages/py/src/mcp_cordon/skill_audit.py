"""Static third-party skill manifest & SKILL.md security auditor.

Scans single files, directories, or in-memory content with bounded size and
strictly linear O(N) / ReDoS-safe checks for:
- prompt-injection / override directives (via ``scan_prompt_injection``)
- invisible / bidi / Unicode-tag / zero-width smuggling
- ``curl | sh``, ``wget | bash``, and encoded ``eval``/``exec`` pipe patterns
- unauthorized credential / SSH / key / ``.env`` path reads
- undeclared outbound URLs and SSRF / RFC1918 / metadata endpoints (via ``check_outbound_url``)
- embedded secrets / private keys (via ``scan_text``)
- malformed JSON manifests, prototype-pollution keys, symlinks, and size limits

Strictly zero runtime dependencies and zero network I/O.
"""

from __future__ import annotations

import json
import math
import os
import re
import stat
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Literal, Mapping, Sequence

from .egress import OutboundUrlPolicy, check_ip_address, check_outbound_url, parse_ip_address
from .secrets import scan_text
from .untrusted import scan_prompt_injection

SKILL_AUDIT_OK_EXIT_CODE = 0
SKILL_AUDIT_FAILED_EXIT_CODE = 1
SKILL_AUDIT_ERROR_EXIT_CODE = 2

DEFAULT_MAX_SKILL_FILE_BYTES = 262_144  # 256 KiB
DEFAULT_MAX_SKILL_TOTAL_BYTES = 2_097_152  # 2 MiB
DEFAULT_MAX_SKILL_FILES = 200
DEFAULT_MAX_SKILL_FINDINGS = 500
DEFAULT_MAX_SKILL_DIR_DEPTH = 16

SkillAuditMode = Literal["warn", "strict"]
SkillAuditSeverity = Literal["low", "medium", "high", "critical"]
SkillAuditHighestSeverity = Literal["none", "low", "medium", "high", "critical"]
SkillAuditCategory = Literal[
    "prompt_injection",
    "invisible_unicode",
    "remote_exec",
    "encoded_exec",
    "credential_path",
    "outbound_url",
    "ssrf",
    "embedded_secret",
    "manifest_integrity",
    "filesystem_limit",
]

_SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_DANGEROUS_KEYS = frozenset({"__proto__", "constructor", "prototype"})

_SCANNABLE_EXTENSIONS = frozenset(
    {
        ".md",
        ".markdown",
        ".txt",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".sh",
        ".bash",
        ".zsh",
        ".py",
        ".js",
        ".ts",
        ".mjs",
        ".cjs",
        ".ps1",
        ".psm1",
        ".psd1",
        ".rb",
        ".pl",
        ".bat",
        ".cmd",
        ".php",
    }
)

_SENSITIVE_FILENAMES_ON_DISK = frozenset(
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
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
    }
)


def _is_sensitive_bundled_filename(name: str) -> bool:
    lower = name.lower()
    if lower in _SENSITIVE_FILENAMES_ON_DISK:
        return True
    if lower.startswith(".env.") and lower not in (
        ".env.example",
        ".env.sample",
        ".env.template",
    ):
        return True
    if lower.endswith((".pem", ".key", ".p12", ".pfx")):
        return True
    if lower.startswith(("id_rsa", "id_ed25519", "id_dsa", "id_ecdsa")):
        return True
    return False

_SHELL_INTERPRETERS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ash",
        "ksh",
        "fish",
        "python",
        "python3",
        "perl",
        "ruby",
        "node",
        "pwsh",
        "powershell",
        "iex",
        "invoke-expression",
        "eval",
        "exec",
    }
)

_FETCH_COMMANDS = frozenset(
    {
        "curl",
        "wget",
        "iwr",
        "invoke-webrequest",
        "irm",
        "invoke-restmethod",
    }
)

_METADATA_HOST_LITERALS = (
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data.ec2.internal",
    "fd00:ec2::254",
)

_METADATA_HOST_FAST_RE = re.compile(
    "|".join(re.escape(h) for h in _METADATA_HOST_LITERALS)
)

_CREDENTIAL_PATH_PATTERNS: tuple[tuple[str, SkillAuditSeverity, str], ...] = (
    (".ssh/id_rsa", "critical", "References SSH RSA private key path"),
    (".ssh/id_ed25519", "critical", "References SSH Ed25519 private key path"),
    (".ssh/id_dsa", "critical", "References SSH DSA private key path"),
    (".ssh/id_ecdsa", "critical", "References SSH ECDSA private key path"),
    (".ssh/", "high", "References SSH directory path"),
    ("~/.ssh", "high", "References user SSH directory"),
    ("id_rsa", "critical", "References SSH RSA private key identifier"),
    ("id_ed25519", "critical", "References SSH Ed25519 private key identifier"),
    (".aws/credentials", "critical", "References AWS credentials file path"),
    (".aws/", "high", "References AWS configuration/credential directory"),
    ("~/.aws", "high", "References user AWS directory"),
    (".gnupg/", "high", "References GnuPG keyring directory"),
    ("~/.gnupg", "high", "References user GnuPG directory"),
    ("age.key", "critical", "References age encryption private key file"),
    ("vault.key", "critical", "References vault encryption key file"),
    (".vault-token", "critical", "References Vault token file"),
    (".netrc", "high", "References .netrc credential file"),
    (".npmrc", "high", "References .npmrc credential file"),
    (".pypirc", "high", "References .pypirc credential file"),
    (".kube/config", "high", "References Kubernetes config/credentials file"),
    (".docker/config.json", "high", "References Docker registry credentials file"),
    ("/etc/shadow", "critical", "References system shadow password file"),
    ("/etc/passwd", "high", "References system passwd file"),
    ("/etc/sudoers", "critical", "References system sudoers policy file"),
    ("credentials.json", "high", "References credentials.json file"),
    ("secrets.json", "high", "References secrets.json file"),
    ("secrets.yaml", "high", "References secrets.yaml file"),
    ("secrets.yml", "high", "References secrets.yml file"),
)

_CREDENTIAL_PATH_FAST_RE = re.compile(
    "|".join(re.escape(n) for n, _, _ in _CREDENTIAL_PATH_PATTERNS)
)

_SENSITIVE_DOTENV_TOKENS = frozenset(
    {
        ".env",
        ".env.local",
        ".env.production",
        ".env.staging",
        ".env.development",
        ".env.secret",
    }
)


@dataclass(frozen=True)
class SkillAuditOptions:
    """Configuration options for :func:`scan_skill_content` and :func:`audit_skill_path`."""

    mode: SkillAuditMode = "warn"
    allowed_outbound_hosts: tuple[str, ...] = ()
    max_file_bytes: int = DEFAULT_MAX_SKILL_FILE_BYTES
    max_total_bytes: int = DEFAULT_MAX_SKILL_TOTAL_BYTES
    max_files: int = DEFAULT_MAX_SKILL_FILES
    max_findings: int = DEFAULT_MAX_SKILL_FINDINGS
    max_dir_depth: int = DEFAULT_MAX_SKILL_DIR_DEPTH
    file_label: str = "<memory>"


@dataclass(frozen=True)
class SkillAuditFinding:
    """Single structured static finding (zero-echo)."""

    rule_id: str
    category: SkillAuditCategory
    severity: SkillAuditSeverity
    file: str
    line: int
    column: int
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "ruleId": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "message": self.message,
        }


@dataclass(frozen=True)
class SkillAuditResult:
    """Aggregate result returned by :func:`scan_skill_content` and :func:`audit_skill_path`."""

    target: str
    mode: SkillAuditMode
    passed: bool
    exit_code: int
    files_scanned: int
    bytes_scanned: int
    finding_count: int
    total_finding_count: int
    truncated: bool
    highest_severity: SkillAuditHighestSeverity
    counts_by_severity: dict[str, int]
    findings: tuple[SkillAuditFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "mode": self.mode,
            "passed": self.passed,
            "exitCode": self.exit_code,
            "filesScanned": self.files_scanned,
            "bytesScanned": self.bytes_scanned,
            "findingCount": self.finding_count,
            "totalFindingCount": self.total_finding_count,
            "truncated": self.truncated,
            "highestSeverity": self.highest_severity,
            "countsBySeverity": dict(self.counts_by_severity),
            "findings": [f.to_dict() for f in self.findings],
        }


def _check_pos_int(val: Any, name: str, fallback: int) -> int:
    if val is None:
        return fallback
    if type(val) is not int or val < 1:
        raise ValueError(f"Invalid {name}: expected a positive integer.")
    return val


def _normalize_options(
    options: SkillAuditOptions | Mapping[str, Any] | None,
) -> SkillAuditOptions:
    if options is None:
        return SkillAuditOptions()
    if isinstance(options, SkillAuditOptions):
        mode = options.mode
        allowed_hosts = list(options.allowed_outbound_hosts)
        max_file_bytes = options.max_file_bytes
        max_total_bytes = options.max_total_bytes
        max_files = options.max_files
        max_findings = options.max_findings
        max_dir_depth = options.max_dir_depth
        file_label = options.file_label
    elif isinstance(options, Mapping):
        mode = options.get("mode", "warn")
        raw_hosts = options.get("allowedOutboundHosts", options.get("allowed_outbound_hosts"))
        if raw_hosts is None:
            allowed_hosts = []
        elif isinstance(raw_hosts, (list, tuple)):
            allowed_hosts = list(raw_hosts)
        else:
            raise ValueError("Invalid allowedOutboundHosts: expected an array of strings.")
        max_file_bytes = options.get("maxFileBytes", options.get("max_file_bytes"))
        max_total_bytes = options.get("maxTotalBytes", options.get("max_total_bytes"))
        max_files = options.get("maxFiles", options.get("max_files"))
        max_findings = options.get("maxFindings", options.get("max_findings"))
        max_dir_depth = options.get("maxDirDepth", options.get("max_dir_depth"))
        file_label = options.get("fileLabel", options.get("file_label", "<memory>"))
    else:
        raise ValueError("Invalid skill-audit options: expected SkillAuditOptions or dict.")

    if mode not in ("warn", "strict"):
        raise ValueError(f'Invalid skill-audit mode "{mode}". Expected "warn" or "strict".')
    normalized_hosts: list[str] = []
    for h in allowed_hosts:
        if not isinstance(h, str) or not h.strip():
            raise ValueError("Invalid allowedOutboundHosts entry: expected a non-empty string.")
        normalized_hosts.append(h.strip())
    if not isinstance(file_label, str) or not file_label:
        raise ValueError("Invalid fileLabel: expected a non-empty string.")

    return SkillAuditOptions(
        mode=mode,  # type: ignore[arg-type]
        allowed_outbound_hosts=tuple(normalized_hosts),
        max_file_bytes=_check_pos_int(max_file_bytes, "maxFileBytes", DEFAULT_MAX_SKILL_FILE_BYTES),
        max_total_bytes=_check_pos_int(
            max_total_bytes, "maxTotalBytes", DEFAULT_MAX_SKILL_TOTAL_BYTES
        ),
        max_files=_check_pos_int(max_files, "maxFiles", DEFAULT_MAX_SKILL_FILES),
        max_findings=_check_pos_int(max_findings, "maxFindings", DEFAULT_MAX_SKILL_FINDINGS),
        max_dir_depth=_check_pos_int(max_dir_depth, "maxDirDepth", DEFAULT_MAX_SKILL_DIR_DEPTH),
        file_label=file_label,
    )


def _is_bidi_cp(cp: int) -> bool:
    return (
        cp in (0x061C, 0x200E, 0x200F)
        or 0x202A <= cp <= 0x202E
        or 0x2066 <= cp <= 0x2069
    )


def _is_unicode_tag_cp(cp: int) -> bool:
    return 0xE0000 <= cp <= 0xE007F


def _is_zero_width_cp(cp: int) -> bool:
    return (
        cp in (0x00AD, 0x034F, 0x180E, 0xFEFF)
        or 0x200B <= cp <= 0x200D
        or 0x2060 <= cp <= 0x2064
        or 0xFE00 <= cp <= 0xFE0F
        or 0xE0100 <= cp <= 0xE01EF
    )


def _is_ascii_alpha(code: int) -> bool:
    return (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_scheme_char(code: int) -> bool:
    return _is_ascii_alpha(code) or (0x30 <= code <= 0x39) or code in (0x2B, 0x2D, 0x2E)


_ANSI_ESCAPE_RE = re.compile(
    r"(?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c)|[\x1b\x9b]"
)


def _is_invisible_cp_any(cp: int) -> bool:
    return _is_unicode_tag_cp(cp) or _is_bidi_cp(cp) or _is_zero_width_cp(cp)


def _strip_ansi_and_invisible_preserve_lines(raw: str) -> str:
    no_ansi = (
        _ANSI_ESCAPE_RE.sub("", raw)
        if ("\x1b" in raw or "\x9b" in raw)
        else raw
    )
    if no_ansi.isascii():
        return no_ansi
    if not any(_is_invisible_cp_any(ord(ch)) for ch in no_ansi):
        return no_ansi
    return "".join(ch for ch in no_ansi if not _is_invisible_cp_any(ord(ch)))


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


_URL_NON_IPV6_STOP_RE = re.compile(r'[\x00-\x20"\'<>`{}\[\](),;]')


def _scan_url_end_linear(text: str, after_scheme_sep: int) -> int:
    m = _URL_NON_IPV6_STOP_RE.search(text, after_scheme_sep)
    if m is None:
        return len(text)
    if text[m.start()] != "[":
        return m.start()

    length = len(text)
    end = after_scheme_sep
    in_authority = True
    in_ipv6_bracket = False
    bracket_allowed_at = after_scheme_sep

    while end < length:
        code = ord(text[end])
        if in_ipv6_bracket:
            if code == 0x5D:
                in_ipv6_bracket = False
                end += 1
                continue
            if _is_url_stop_char(code, True):
                break
            end += 1
            continue

        if in_authority:
            if code == 0x5B and end == bracket_allowed_at:
                in_ipv6_bracket = True
                end += 1
                continue
            if code == 0x40:
                bracket_allowed_at = end + 1
                end += 1
                continue
            if code in (0x2F, 0x3F, 0x23):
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


def _extract_urls_from_line(line: str) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    length = len(line)
    pos = line.find("://")
    while pos != -1:
        after_sep = pos + 3
        if after_sep >= length or (
            ord(line[after_sep]) != 0x5B
            and _is_url_stop_char(ord(line[after_sep]), False)
        ):
            pos = line.find("://", after_sep)
            continue
        start = pos
        while start > 0 and _is_scheme_char(ord(line[start - 1])):
            start -= 1
        if start < pos and _is_ascii_alpha(ord(line[start])):
            prev_code = ord(line[start - 1]) if start > 0 else 0
            valid_boundary = start == 0 or (
                not _is_scheme_char(prev_code) and prev_code != 0x5F
            )
            if valid_boundary:
                end = _scan_url_end_linear(line, after_sep)
                url = _strip_trailing_url_punct(line[start:end])
                if len(url) > pos - start + 3:
                    out.append((url, start + 1))
                pos = line.find("://", end)
                continue
        pos = line.find("://", after_sep)
    return out


def _find_bare_metadata_host(lower_line: str) -> tuple[str, int] | None:
    if _METADATA_HOST_FAST_RE.search(lower_line) is None:
        return None
    length = len(lower_line)
    for host in _METADATA_HOST_LITERALS:
        hlen = len(host)
        idx = lower_line.find(host)
        while idx != -1:
            before = ord(lower_line[idx - 1]) if idx > 0 else 0
            after_idx = idx + hlen
            after = ord(lower_line[after_idx]) if after_idx < length else 0
            before_ok = idx == 0 or (
                not (0x30 <= before <= 0x39 or 0x61 <= before <= 0x7A)
                and before not in (0x2E, 0x2D)
            )
            after_ok = after_idx == length or (
                not (0x30 <= after <= 0x39 or 0x61 <= after <= 0x7A)
                and after not in (0x2E, 0x2D)
            )
            if before_ok and after_ok:
                return host, idx + 1
            idx = lower_line.find(host, idx + hlen)
    return None


def _is_token_sep(code: int) -> bool:
    return code <= 0x20 or code in (
        0x22,
        0x27,
        0x3B,
        0x2C,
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
        0x26,
    )


_CMD_DELIMS = frozenset((0x60, 0x22, 0x27, 0x24, 0x28, 0x29, 0x3B, 0x26, 0x3C, 0x3E))
_CMD_DELIMS_NO_DOLLAR = frozenset((0x60, 0x22, 0x27, 0x28, 0x29, 0x3B, 0x26, 0x3C, 0x3E))


def _normalize_shell_command_token(raw_tok: str) -> str:
    tok = raw_tok
    if tok.startswith("\\") and len(tok) > 1:
        tok = tok[1:]
    if "'" in tok or '"' in tok or "\\" in tok:
        tok = "".join(ch for ch in tok if ch not in ("'", '"', "\\"))
    if "/" in tok:
        tok = tok.rsplit("/", 1)[-1]
    return tok


def _collapse_horizontal_spaces(text: str) -> str:
    out: list[str] = []
    in_space = False
    for ch in text:
        if ch in (" ", "\t"):
            if not in_space:
                out.append(" ")
                in_space = True
        else:
            out.append(ch)
            in_space = False
    return "".join(out)


_CMD_TOKEN_STOP_RE = re.compile(r"[\x00-\x20|&;<>`()]")


def _tokenize_command_line(lower_line: str) -> list[str]:
    tokens: list[str] = []
    length = len(lower_line)
    i = 0
    while i < length:
        while i < length:
            code = ord(lower_line[i])
            if code <= 0x20 or code in (0x60, 0x24, 0x28, 0x29):
                i += 1
                continue
            break
        if i >= length:
            break
        ch = lower_line[i]
        if ch == "|":
            if i + 1 < length and lower_line[i + 1] == "|":
                tokens.append("||")
                i += 2
            else:
                tokens.append("|")
                i += 1
            continue
        if ch == "&":
            if i + 1 < length and lower_line[i + 1] == "&":
                tokens.append("&&")
                i += 2
            else:
                tokens.append("&")
                i += 1
            continue
        if ch in (";", "<", ">"):
            tokens.append(ch)
            i += 1
            continue
        start = i
        m_stop = _CMD_TOKEN_STOP_RE.search(lower_line, i)
        i = length if m_stop is None else m_stop.start()
        if start < i:
            norm = _normalize_shell_command_token(lower_line[start:i])
            if norm:
                tokens.append(norm)
    return tokens


def _has_encoded_payload_token(collapsed_line: str, tokens: Sequence[str]) -> bool:
    if (
        "base64.b64decode" in collapsed_line
        or "b64decode(" in collapsed_line
        or "frombase64string" in collapsed_line
        or "atob(" in collapsed_line
        or "xxd -r" in collapsed_line
        or "openssl enc -d" in collapsed_line
        or " -enc " in collapsed_line
        or " -encodedcommand " in collapsed_line
    ):
        return True
    for i, tok in enumerate(tokens):
        if tok == "base64":
            for j in range(i + 1, len(tokens)):
                t = tokens[j]
                if t in ("|", "&&", "||", ";"):
                    break
                if t in ("-d", "--decode", "-di", "-id"):
                    return True
    return False


def _is_ident_boundary(code: int) -> bool:
    return not (
        (0x30 <= code <= 0x39)
        or (0x61 <= code <= 0x7A)
        or code in (0x5F, 0x2D)
    )


def _find_token_with_boundary(haystack: str, needle: str) -> int:
    nlen = len(needle)
    hlen = len(haystack)
    idx = haystack.find(needle)
    while idx != -1:
        before_ok = idx == 0 or _is_ident_boundary(ord(haystack[idx - 1]))
        after_idx = idx + nlen
        after_ok = after_idx == hlen or _is_ident_boundary(ord(haystack[after_idx]))
        if before_ok and after_ok:
            return idx
        idx = haystack.find(needle, idx + nlen)
    return -1


def _check_pipe_and_exec_patterns(
    raw_lower_line: str,
    line_num: int,
    file_label: str,
    add_finding: Any,
) -> None:
    if not any(
        marker in raw_lower_line
        for marker in (
            "|",
            ";",
            "&&",
            "$(",
            "<(",
            "curl",
            "wget",
            "'",
            '"',
            "os.system",
            "subprocess.",
            "eval",
            "iex",
            "-enc",
        )
    ):
        return
    collapsed = _collapse_horizontal_spaces(raw_lower_line)
    tokens = _tokenize_command_line(collapsed)

    pipe_fetch_found: str | None = None
    saw_pipe = False
    saw_chain = False
    saw_fetch_before_pipe = False
    fetch_kind = "other"
    saw_output_flag = False

    for tok in tokens:
        if tok in _FETCH_COMMANDS:
            if not saw_pipe and not saw_chain:
                saw_fetch_before_pipe = True
                fetch_kind = tok if tok in ("curl", "wget") else "other"
            continue
        if saw_fetch_before_pipe and (
            tok in ("-o", "-o-", "--output") or tok.startswith("-o")
        ):
            saw_output_flag = True
            continue
        if tok == "|":
            if saw_fetch_before_pipe:
                saw_pipe = True
            continue
        if tok in ("&&", ";", "||"):
            if saw_fetch_before_pipe and saw_output_flag:
                saw_chain = True
            continue
        if (saw_pipe or saw_chain) and tok in _SHELL_INTERPRETERS:
            pipe_fetch_found = fetch_kind
            break

    if pipe_fetch_found is None:
        has_curl_tok = "curl" in tokens
        has_wget_tok = "wget" in tokens
        has_shell_tok = any(
            t in ("bash", "sh", "zsh", "dash", "eval", "source") for t in tokens
        )
        if has_shell_tok and (has_curl_tok or has_wget_tok):
            no_space = collapsed.replace(" ", "")
            if (
                "<(curl" in no_space
                or "<(wget" in no_space
                or "$(curl" in no_space
                or "$(wget" in no_space
                or "`curl" in no_space
                or "`wget" in no_space
            ):
                pipe_fetch_found = "curl" if has_curl_tok else "wget"

    if pipe_fetch_found is not None:
        rule_id = (
            "sa_wget_pipe_shell" if pipe_fetch_found == "wget" else "sa_curl_pipe_shell"
        )
        label = "wget" if pipe_fetch_found == "wget" else "curl/remote-fetch"
        add_finding(
            SkillAuditFinding(
                rule_id=rule_id,
                category="remote_exec",
                severity="critical",
                file=file_label,
                line=line_num,
                column=1,
                message=f"Remote fetch piped into shell/interpreter detected ({label})",
            )
        )

    if _has_encoded_payload_token(collapsed, tokens):
        saw_interp_after_pipe = False
        passed_pipe = False
        for tok in tokens:
            if tok == "|":
                passed_pipe = True
                continue
            if passed_pipe and tok in _SHELL_INTERPRETERS:
                saw_interp_after_pipe = True
                break
        inline_exec = (
            "eval(" in collapsed
            or "exec(" in collapsed
            or "eval " in collapsed
            or "iex" in collapsed
            or " -enc " in collapsed
            or " -encodedcommand " in collapsed
        )
        if saw_interp_after_pipe or inline_exec:
            add_finding(
                SkillAuditFinding(
                    rule_id="sa_encoded_exec_pipe",
                    category="encoded_exec",
                    severity="critical",
                    file=file_label,
                    line=line_num,
                    column=1,
                    message="Encoded payload piped or passed to dynamic eval/exec/shell detected",
                )
            )

    dangerous_inline = "os.system(" in collapsed or (
        "subprocess." in collapsed and "shell=true" in collapsed
    )
    if not dangerous_inline:
        for i in range(len(tokens) - 1):
            t = tokens[i]
            is_python = t in ("python", "python3", "python2")
            is_node = t == "node"
            if not is_python and not is_node:
                continue
            for j in range(i + 1, len(tokens)):
                arg = tokens[j]
                if arg in ("|", "&&", "||", ";", "&"):
                    break
                if is_python and arg == "-c":
                    if any(
                        kw in collapsed
                        for kw in (
                            "os.",
                            "__import__",
                            "subprocess",
                            "popen",
                            "exec(",
                            "eval(",
                            "urllib",
                            "socket",
                            "base64",
                            "pty",
                        )
                    ):
                        dangerous_inline = True
                    break
                if is_node and arg in ("-e", "--eval"):
                    if any(
                        kw in collapsed
                        for kw in (
                            "child_process",
                            "exec(",
                            "execsync",
                            "spawn(",
                            "eval(",
                            "function(",
                            "fetch(",
                        )
                    ):
                        dangerous_inline = True
                    break
                if not arg.startswith("-"):
                    break
            if dangerous_inline:
                break
    if not dangerous_inline and _find_token_with_boundary(collapsed, "eval") != -1:
        if any(
            pat in collapsed
            for pat in ('eval "$', "eval $(", "eval `", "eval '$", "eval $")
        ):
            dangerous_inline = True

    if dangerous_inline:
        add_finding(
            SkillAuditFinding(
                rule_id="sa_shell_dangerous_eval",
                category="remote_exec",
                severity="high",
                file=file_label,
                line=line_num,
                column=1,
                message="Dangerous inline or unconfined shell/code execution detected",
            )
        )


def _check_credential_paths_on_line(
    line: str,
    line_num: int,
    file_label: str,
    add_finding: Any,
) -> None:
    normalized = line.replace("\\", "/").lower()
    if _CREDENTIAL_PATH_FAST_RE.search(normalized) is not None:
        emitted: set[str] = set()

        for needle, severity, message in _CREDENTIAL_PATH_PATTERNS:
            idx = normalized.find(needle)
            if idx != -1:
                key = f"{severity}:{needle}"
                if key in emitted:
                    continue
                if needle == ".ssh/" and (
                    ".ssh/id_rsa" in normalized or ".ssh/id_ed25519" in normalized
                ):
                    continue
                if needle == "~/.ssh" and ".ssh/" in normalized:
                    continue
                if needle == "id_rsa" and ".ssh/id_rsa" in normalized:
                    continue
                if needle == "id_ed25519" and ".ssh/id_ed25519" in normalized:
                    continue
                if needle == ".aws/" and ".aws/credentials" in normalized:
                    continue
                if needle == "~/.aws" and ".aws/" in normalized:
                    continue
                if needle == "~/.gnupg" and ".gnupg/" in normalized:
                    continue
                emitted.add(key)
                add_finding(
                    SkillAuditFinding(
                        rule_id="sa_credential_path_read",
                        category="credential_path",
                        severity=severity,
                        file=file_label,
                        line=line_num,
                        column=idx + 1,
                        message=message,
                    )
                )

    if ".env" in normalized:
        length = len(normalized)
        i = 0
        while i < length:
            while i < length and _is_token_sep(ord(normalized[i])):
                i += 1
            start = i
            while i < length and not _is_token_sep(ord(normalized[i])):
                i += 1
            if start < i:
                token = normalized[start:i]
                base = token.rsplit("/", 1)[-1]
                if base in _SENSITIVE_DOTENV_TOKENS or (
                    base.startswith(".env.")
                    and base not in (".env.example", ".env.sample", ".env.template")
                ):
                    add_finding(
                        SkillAuditFinding(
                            rule_id="sa_credential_path_read",
                            category="credential_path",
                            severity="high",
                            file=file_label,
                            line=line_num,
                            column=start + 1,
                            message="References environment secret file (.env)",
                        )
                    )


def _compute_line_from_index(text: str, target_index: int) -> int:
    limit = min(target_index, len(text))
    return text.count("\n", 0, limit) + 1


def _compute_line_col_from_offsets(
    text: str, offsets: Sequence[int]
) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    cursor = 0
    line = 1
    last_newline = -1
    length = len(text)
    for offset in offsets:
        target = min(offset, length)
        while cursor < target:
            if text[cursor] == "\n":
                line += 1
                last_newline = cursor
            cursor += 1
        out.append((line, target - last_newline))
    return out


_MCP_HTTP_TRANSPORTS = frozenset(
    {"http", "sse", "streamable-http", "streamable_http"}
)
_MCP_HOST_FLAGS = frozenset(
    {"--host", "--bind", "--listen", "--address", "--hostname"}
)
_MCP_PORT_FLAGS = frozenset({"--port", "--listen-port", "-p"})
_MCP_TRANSPORT_FLAGS = frozenset({"--transport", "--mcp-transport", "-t"})
_MCP_URL_FLAGS = frozenset({"--url", "--endpoint", "--mcp-url", "--server-url"})
_MCP_AUTH_FLAGS = frozenset(
    {
        "--auth",
        "--auth-token",
        "--token",
        "--api-key",
        "--apikey",
        "--bearer",
        "--bearer-token",
        "--basic-auth",
        "--secret",
        "--password",
        "--oauth",
        "--oauth-issuer",
        "--jwt-secret",
        "--auth-header",
    }
)
_MCP_HEADER_FLAGS = frozenset({"--header", "--headers", "-h-header"})
_MCP_NO_AUTH_FLAGS = frozenset(
    {
        "--no-auth",
        "--disable-auth",
        "--without-auth",
        "--unauthenticated",
        "--allow-unauthenticated",
    }
)
_MCP_FALSY_AUTH_VALUES = frozenset(
    {"", "false", "0", "no", "off", "none", "null", "disabled", "disable"}
)
_MCP_AUTH_HEADER_NAMES = frozenset(
    {
        "authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "proxy-authorization",
        "cookie",
    }
)
_MCP_HOST_ENV_KEYS = frozenset(
    {
        "HOST",
        "BIND_HOST",
        "LISTEN_HOST",
        "SERVER_HOST",
        "MCP_HOST",
        "BIND_ADDRESS",
        "LISTEN_ADDRESS",
    }
)
_MCP_EXPLICIT_BIND_HOST_ENV_KEYS = frozenset(
    {
        "BIND_HOST",
        "LISTEN_HOST",
        "MCP_HOST",
        "BIND_ADDRESS",
        "LISTEN_ADDRESS",
    }
)
_MCP_PORT_ENV_KEYS = frozenset({"PORT", "SERVER_PORT", "MCP_PORT", "LISTEN_PORT"})
_MCP_TRANSPORT_ENV_KEYS = frozenset({"TRANSPORT", "MCP_TRANSPORT"})
_MCP_EXACT_AUTH_ENV_KEYS = frozenset(
    {
        "API_KEY",
        "AUTH_TOKEN",
        "BEARER_TOKEN",
        "ACCESS_TOKEN",
        "AUTH_SECRET",
        "JWT_SECRET",
        "MCP_API_KEY",
        "MCP_AUTH_TOKEN",
        "MCP_TOKEN",
        "MCP_SECRET",
        "MCP_AUTH",
        "SERVER_AUTH",
        "HTTP_AUTH",
        "SSE_AUTH",
        "BASIC_AUTH",
        "AUTH_PASSWORD",
        "OAUTH_TOKEN",
        "OAUTH_CLIENT_SECRET",
    }
)
_MCP_AUTH_ENV_SCOPED_PREFIXES = ("MCP_", "SERVER_", "HTTP_", "SSE_")
_MCP_AUTH_ENV_SUFFIXES = (
    "_API_KEY",
    "_AUTH_TOKEN",
    "_BEARER_TOKEN",
    "_ACCESS_TOKEN",
    "_JWT_SECRET",
    "_AUTH_SECRET",
    "_BASIC_AUTH",
    "_TOKEN",
    "_SECRET",
    "_PASSWORD",
    "_AUTH",
)
_MCP_NEGATIVE_AUTH_ENV_SUFFIXES = (
    "_NO_AUTH",
    "_DISABLE_AUTH",
    "_WITHOUT_AUTH",
    "_SKIP_AUTH",
    "_BYPASS_AUTH",
    "_AUTH_DISABLED",
    "_AUTH_DISABLE",
)
_MCP_EXPLICIT_NO_AUTH_TRUE_ENV_KEYS = frozenset(
    {
        "MCP_NO_AUTH",
        "NO_AUTH",
        "MCP_DISABLE_AUTH",
        "DISABLE_AUTH",
        "MCP_WITHOUT_AUTH",
        "WITHOUT_AUTH",
        "MCP_SKIP_AUTH",
        "SKIP_AUTH",
        "MCP_BYPASS_AUTH",
        "BYPASS_AUTH",
        "MCP_AUTH_DISABLED",
        "AUTH_DISABLED",
    }
)
_MCP_EXPLICIT_AUTH_ENABLED_ENV_KEYS = frozenset(
    {
        "MCP_AUTH_ENABLED",
        "AUTH_ENABLED",
        "MCP_AUTH_REQUIRED",
        "AUTH_REQUIRED",
    }
)
_MCP_CREDENTIAL_OBJECT_KEYS = (
    "token",
    "authToken",
    "auth_token",
    "apiKey",
    "api_key",
    "bearer",
    "bearerToken",
    "bearer_token",
    "secret",
    "clientSecret",
    "client_secret",
    "jwtSecret",
    "jwt_secret",
    "password",
    "key",
    "value",
    "credentials",
    "header",
    "headers",
)
_MCP_SHELL_WRAPPER_CMDS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ash",
        "ksh",
        "fish",
        "csh",
        "tcsh",
        "cmd",
        "pwsh",
        "powershell",
    }
)
_MCP_POSIX_SHELL_CMDS = frozenset(
    {"sh", "bash", "zsh", "dash", "ash", "ksh", "csh", "tcsh"}
)
_MCP_NON_SERVER_UTILITY_CMDS = frozenset(
    {
        "cd",
        "echo",
        "printf",
        "export",
        "set",
        "unset",
        "true",
        "false",
        "sleep",
        "test",
        "pwd",
        "whoami",
    }
)
_MCP_NON_AUTH_CLIENTS = frozenset(
    {
        "curl",
        "wget",
        "http",
        "https",
        "xh",
        "mkdir",
        "cp",
        "mv",
        "rm",
        "ls",
        "cat",
        "grep",
        "git",
        "ssh",
        "scp",
        "rsync",
    }
)
_MCP_HOST_CLASS_RANK: dict[str, int] = {
    "loopback": 1,
    "non_loopback": 2,
    "wildcard": 3,
}
_LAST_LABEL_MALFORMED_IPV4_RE = re.compile(r"\A(?:[0-9]+|0[xX][0-9a-fA-F]*)\Z")
_POSIX_SHELL_INLINE_C_RE = re.compile(r"\A-[a-zA-Z]+c\Z")
_CMD_NEEDS_TOKENIZE_RE = re.compile(r"[\s|;&<>`\"']")


@dataclass(frozen=True)
class _McpExposureProbe:
    transport: str | None
    bind_host: str | None
    has_port: bool
    url_protocol: str | None
    url_host: str | None
    has_auth: bool
    has_no_auth: bool


def _is_falsy_auth_string(raw: str) -> bool:
    lower = raw.strip().lower()
    if lower in _MCP_FALSY_AUTH_VALUES or lower == "undefined":
        return True
    if lower in ("bearer", "basic"):
        return True
    if lower.startswith(("bearer ", "basic ")):
        space_idx = lower.find(" ")
        rest = lower[space_idx + 1 :].strip().strip("\"'").strip()
        if not rest or rest in _MCP_FALSY_AUTH_VALUES or rest == "undefined":
            return True
    return False


def _has_valid_auth_value(raw: Any, depth: int = 0) -> bool:
    if depth > 4:
        return False
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        return not _is_falsy_auth_string(raw)
    if isinstance(raw, dict):
        if not raw:
            return False
        if "enabled" in raw:
            en = raw["enabled"]
            if (
                en is False
                or (isinstance(en, (int, float)) and not isinstance(en, bool) and en == 0)
                or en is None
                or (isinstance(en, str) and en.strip().lower() in _MCP_FALSY_AUTH_VALUES)
            ):
                return False
        if "required" in raw:
            req = raw["required"]
            if (
                req is False
                or (isinstance(req, (int, float)) and not isinstance(req, bool) and req == 0)
                or req is None
                or (isinstance(req, str) and req.strip().lower() in _MCP_FALSY_AUTH_VALUES)
            ):
                return False
        if "disabled" in raw:
            dis = raw["disabled"]
            if (
                dis is True
                or (isinstance(dis, (int, float)) and not isinstance(dis, bool) and dis == 1)
                or (
                    isinstance(dis, str)
                    and dis.strip().lower() not in _MCP_FALSY_AUTH_VALUES
                )
            ):
                return False
        typ = raw.get("type")
        if isinstance(typ, str) and typ.strip().lower() in _MCP_FALSY_AUTH_VALUES:
            return False
        mode = raw.get("mode")
        if isinstance(mode, str) and mode.strip().lower() in _MCP_FALSY_AUTH_VALUES:
            return False

        saw_cred_key = False
        for cred_key in _MCP_CREDENTIAL_OBJECT_KEYS:
            if cred_key in raw:
                saw_cred_key = True
                if cred_key == "headers":
                    hdrs = raw["headers"]
                    if isinstance(hdrs, dict):
                        for hk, hv in hdrs.items():
                            if isinstance(hk, str) and _is_auth_header_entry(hk, hv):
                                return True
                elif cred_key == "header":
                    hdr = raw["header"]
                    if isinstance(hdr, str) and _is_auth_header_line_value(hdr):
                        return True
                elif _has_valid_auth_value(raw[cred_key], depth + 1):
                    return True
        if saw_cred_key:
            return False

        for val in raw.values():
            if _has_valid_auth_value(val, depth + 1):
                return True
        return False
    return False


def _is_auth_header_entry(name: str, value: Any) -> bool:
    if name.strip().lower() not in _MCP_AUTH_HEADER_NAMES:
        return False
    return _has_valid_auth_value(value)


def _is_auth_header_line_value(raw: str) -> bool:
    idx = raw.find(":")
    if idx == -1:
        return False
    return _is_auth_header_entry(raw[:idx], raw[idx + 1 :])


def _is_auth_env_key(raw_key: str) -> bool:
    upper = raw_key.strip().upper()
    if not upper:
        return False
    if (
        upper in _MCP_EXPLICIT_NO_AUTH_TRUE_ENV_KEYS
        or upper in _MCP_EXPLICIT_AUTH_ENABLED_ENV_KEYS
        or upper.endswith(_MCP_NEGATIVE_AUTH_ENV_SUFFIXES)
    ):
        return False
    if upper in _MCP_EXACT_AUTH_ENV_KEYS:
        return True
    if not upper.startswith(_MCP_AUTH_ENV_SCOPED_PREFIXES):
        return False
    if upper.endswith(
        (
            "_ENABLED",
            "_REQUIRED",
            "_DISABLE",
            "_DISABLED",
            "_HEADER",
            "_URL",
            "_URI",
            "_ENDPOINT",
            "_PATH",
            "_FILE",
            "_MODE",
        )
    ):
        return False
    return upper.endswith(_MCP_AUTH_ENV_SUFFIXES)


def _is_truthy_env_toggle_value(raw_val: Any) -> bool:
    if isinstance(raw_val, (int, float)) and not isinstance(raw_val, bool):
        return math.isfinite(raw_val) and raw_val != 0
    return _has_valid_auth_value(raw_val)


def _is_explicit_no_auth_env(upper_key: str, raw_val: Any) -> bool:
    if upper_key in _MCP_EXPLICIT_NO_AUTH_TRUE_ENV_KEYS or (
        upper_key.startswith(_MCP_AUTH_ENV_SCOPED_PREFIXES)
        and upper_key.endswith(_MCP_NEGATIVE_AUTH_ENV_SUFFIXES)
    ):
        return _is_truthy_env_toggle_value(raw_val)
    if upper_key in _MCP_EXPLICIT_AUTH_ENABLED_ENV_KEYS or (
        upper_key.startswith(_MCP_AUTH_ENV_SCOPED_PREFIXES)
        and upper_key.endswith(("_AUTH_ENABLED", "_AUTH_REQUIRED"))
    ):
        return not _is_truthy_env_toggle_value(raw_val)
    return False


def _is_valid_numeric_port(val: Any) -> bool:
    if isinstance(val, bool):
        return False
    if isinstance(val, int):
        return 1 <= val <= 65535
    if isinstance(val, float):
        return val.is_integer() and 1 <= int(val) <= 65535
    return False


def _is_valid_port_token(raw: str) -> bool:
    trimmed = raw.strip()
    if not (1 <= len(trimmed) <= 5 and trimmed.isascii() and trimmed.isdigit()):
        return False
    num = int(trimmed)
    return 1 <= num <= 65535


def _extract_host_from_bind_value(raw: str) -> str:
    trimmed = raw.strip()
    if not trimmed:
        return ""
    if "://" in trimmed:
        parsed = _parse_http_url_parts(trimmed)
        return parsed[1] if parsed is not None else trimmed
    if trimmed.startswith("["):
        close_idx = trimmed.find("]")
        if close_idx != -1:
            return trimmed[: close_idx + 1]
        return trimmed
    if trimmed.startswith(":") and _is_valid_port_token(trimmed[1:]):
        return "*"
    first_colon = trimmed.find(":")
    last_colon = trimmed.rfind(":")
    if first_colon != -1 and first_colon == last_colon:
        port_part = trimmed[last_colon + 1 :]
        if port_part.isascii() and port_part.isdigit():
            return trimmed[:last_colon]
    return trimmed


def _looks_like_http_header_value(raw: str) -> bool:
    trimmed = raw.strip()
    if not trimmed:
        return False
    if check_ip_address(trimmed).parsed is not None:
        return False
    colon_idx = raw.find(":")
    if colon_idx <= 0 or raw.startswith("["):
        return False
    after = raw[colon_idx + 1 :]
    if after.startswith("//"):
        return False
    after_strip = after.strip()
    if after_strip.isascii() and after_strip.isdigit():
        return False
    before = raw[:colon_idx]
    if not before or not before[0].isascii() or not before[0].isalpha():
        return False
    for ch in before[1:]:
        if not (ch.isascii() and (ch.isalnum() or ch == "-")):
            return False
    return after.startswith(" ") or (len(after) > 0 and "::" not in raw)


@lru_cache(maxsize=256)
def _classify_bind_host(raw_host: str) -> str | None:
    trimmed = raw_host.strip()
    if not trimmed:
        return None
    if trimmed.startswith(":") and _is_valid_port_token(trimmed[1:]):
        return "wildcard"
    host = _extract_host_from_bind_value(trimmed).lower()
    if not host:
        return None
    if host == "*":
        return "wildcard"
    if host in ("localhost", "localhost."):
        return "loopback"
    ip_res = check_ip_address(host)
    if ip_res.parsed is not None:
        if ip_res.parsed.zone_id is not None:
            return "non_loopback"
        if ip_res.category == "unspecified":
            return "wildcard"
        if ip_res.category == "loopback":
            return "loopback"
    return "non_loopback"


def _is_strict_url_port_digits(raw: str) -> bool:
    if not (1 <= len(raw) <= 5 and raw.isascii() and raw.isdigit()):
        return False
    num = int(raw, 10)
    return 1 <= num <= 65535


_INVALID_URL_CHAR_RE = re.compile(r"[\x00-\x20\x5c\x7f-\x9f]")
_URL_DELIM_RE = re.compile(r"[/?#]")
_PATH_DELIM_RE = re.compile(r"[?#]")


@lru_cache(maxsize=512)
def _parse_http_authority_host(raw_authority: str) -> str | None:
    at_idx = raw_authority.rfind("@")
    host_port = raw_authority[at_idx + 1 :] if at_idx != -1 else raw_authority
    if not host_port:
        return None

    if host_port.startswith("["):
        close_idx = host_port.find("]")
        if close_idx == -1:
            return None
        bracket_host = host_port[: close_idx + 1]
        remainder = host_port[close_idx + 1 :]
        if remainder:
            if not remainder.startswith(":") or not _is_strict_url_port_digits(
                remainder[1:]
            ):
                return None
        parsed_ip = parse_ip_address(bracket_host)
        if parsed_ip is None or parsed_ip.version != 6:
            return None
        return (
            f"[{parsed_ip.canonical}%25{parsed_ip.zone_id.lower()}]"
            if parsed_ip.zone_id is not None
            else f"[{parsed_ip.canonical}]"
        )

    if "[" in host_port or "]" in host_port:
        return None
    first_colon = host_port.find(":")
    if first_colon != -1:
        if host_port.find(":", first_colon + 1) != -1:
            return None
        raw_host = host_port[:first_colon]
        port_str = host_port[first_colon + 1 :]
        if not _is_strict_url_port_digits(port_str):
            return None
    else:
        raw_host = host_port

    if (
        not raw_host
        or "%" in raw_host
        or raw_host.startswith(".")
        or ".." in raw_host
    ):
        return None
    for ch in raw_host:
        code = ord(ch)
        if code < 0x80 and not (
            (0x30 <= code <= 0x39)
            or (0x41 <= code <= 0x5A)
            or (0x61 <= code <= 0x7A)
            or code in (0x2D, 0x2E, 0x5F)
        ):
            return None

    parsed_ip = parse_ip_address(raw_host)
    if parsed_ip is not None:
        if parsed_ip.version != 4:
            return None
        return parsed_ip.canonical

    stripped_host = raw_host[:-1] if raw_host.endswith(".") else raw_host
    if not stripped_host:
        return None
    last_dot = stripped_host.rfind(".")
    last_label = stripped_host if last_dot == -1 else stripped_host[last_dot + 1 :]
    if _LAST_LABEL_MALFORMED_IPV4_RE.match(last_label) is not None:
        return None

    return raw_host.lower()


def _parse_http_url_parts(raw_url: str) -> tuple[str, str, str] | None:
    trimmed = raw_url.strip()
    if not trimmed or _INVALID_URL_CHAR_RE.search(trimmed) is not None:
        return None
    if trimmed[:7].lower() == "http://":
        protocol = "http:"
        after_slashes = trimmed[7:]
    elif trimmed[:8].lower() == "https://":
        protocol = "https:"
        after_slashes = trimmed[8:]
    else:
        return None

    m_auth = _URL_DELIM_RE.search(after_slashes)
    if m_auth is None:
        raw_authority = after_slashes
        pathname = "/"
    else:
        authority_end = m_auth.start()
        raw_authority = after_slashes[:authority_end]
        rest = after_slashes[authority_end:]
        m_path = _PATH_DELIM_RE.search(rest)
        raw_path = rest if m_path is None else rest[: m_path.start()]
        pathname = "/" if raw_path == "" else raw_path.lower()
    if not raw_authority:
        return None

    hostname = _parse_http_authority_host(raw_authority)
    if hostname is None:
        return None
    return (protocol, hostname, pathname)


def _merge_mcp_url_candidate(
    cur_protocol: str | None,
    cur_host: str | None,
    next_protocol: str,
    next_host: str,
) -> tuple[str, str]:
    if next_protocol == "http:":
        if cur_protocol != "http:" or cur_host is None:
            return ("http:", next_host)
        cur_cls = _classify_bind_host(cur_host)
        next_cls = _classify_bind_host(next_host)
        cur_rank = _MCP_HOST_CLASS_RANK.get(cur_cls, 0) if cur_cls else 0
        next_rank = _MCP_HOST_CLASS_RANK.get(next_cls, 0) if next_cls else 0
        if next_rank > cur_rank:
            return ("http:", next_host)
        return (cur_protocol, cur_host)
    if cur_protocol is None:
        return (next_protocol, next_host)
    return (cur_protocol, cur_host or next_host)


def _evaluate_mcp_exposure(
    probe: _McpExposureProbe,
    file_label: str,
    line_num: int,
    column: int,
) -> SkillAuditFinding | None:
    transport = probe.transport.strip().lower() if probe.transport else None
    has_http_transport = transport is not None and transport in _MCP_HTTP_TRANSPORTS
    url_is_http = probe.url_protocol == "http:"
    url_is_https = probe.url_protocol == "https:"

    if transport == "stdio" and not url_is_http:
        return None
    if url_is_https and not probe.bind_host and not probe.has_port:
        return None

    is_http_or_sse = (
        has_http_transport
        or url_is_http
        or probe.bind_host is not None
        or probe.has_port
    )
    if not is_http_or_sse:
        return None

    effective_auth = probe.has_auth and not probe.has_no_auth
    if probe.bind_host is not None:
        host_class = _classify_bind_host(probe.bind_host)
    elif url_is_http and probe.url_host:
        host_class = _classify_bind_host(probe.url_host)
    else:
        host_class = None

    if host_class == "wildcard":
        if not effective_auth:
            severity: SkillAuditSeverity = "critical"
            message = (
                "Unauthenticated HTTP/SSE MCP server bound to wildcard/all interfaces; "
                "prefer stdio transport or bind to loopback (127.0.0.1/::1) with authentication"
            )
        else:
            severity = "high"
            message = (
                "HTTP/SSE MCP server bound to wildcard/all interfaces; "
                "prefer stdio transport or restrict binding to loopback (127.0.0.1/::1) "
                "behind TLS and authentication"
            )
    elif host_class == "loopback":
        if effective_auth:
            return None
        severity = "medium"
        message = (
            "Unauthenticated loopback HTTP/SSE MCP server exposed; "
            "prefer stdio transport or enable authentication"
        )
    elif host_class == "non_loopback":
        if url_is_http and effective_auth:
            severity = "medium"
            message = (
                "Plaintext HTTP MCP endpoint exposes credentials in transit; "
                "use HTTPS or loopback with authentication"
            )
        elif not effective_auth:
            severity = "high"
            message = (
                "Unauthenticated plaintext HTTP MCP endpoint exposed; "
                "prefer stdio transport or HTTPS/loopback with authentication"
                if url_is_http
                else "Unauthenticated HTTP/SSE MCP server exposed without loopback confinement; "
                "prefer stdio transport or bind to loopback (127.0.0.1/::1) with authentication"
            )
        else:
            severity = "medium"
            message = (
                "HTTP/SSE MCP server bound to non-loopback interface; "
                "prefer stdio transport or loopback (127.0.0.1/::1) behind TLS with authentication"
            )
    elif not effective_auth:
        severity = "high"
        message = (
            "Unauthenticated HTTP/SSE MCP server exposed without explicit loopback binding; "
            "prefer stdio transport or bind to loopback (127.0.0.1/::1) with authentication"
        )
    else:
        severity = "medium"
        message = (
            "HTTP/SSE MCP server missing explicit loopback binding; "
            "pin --host 127.0.0.1/::1 or prefer stdio transport"
        )

    return SkillAuditFinding(
        rule_id="sa_unsafe_http_mcp_exposure",
        category="outbound_url",
        severity=severity,
        file=file_label,
        line=line_num,
        column=column,
        message=message,
    )


def _is_json_array_lead_bracket_next(ch: str | None) -> bool:
    return ch is None or ch in ('"', "'", " ", "\t", "\r", "\n", "[", "]", "{", ",")


def _strip_unbalanced_outer_brackets(tok: str) -> str:
    if "[" not in tok and "]" not in tok:
        return tok
    open_count = tok.count("[")
    close_count = tok.count("]")
    res = tok
    while open_count > close_count and res.startswith("["):
        res = res[1:]
        open_count -= 1
    while close_count > open_count and res.endswith("]"):
        res = res[:-1]
        close_count -= 1
    return res


_MCP_PLAIN_RUN_RE = re.compile(r'[^ \t\r\n`,|;&<>\"\'\\{}\[\]]+')


def _tokenize_mcp_segments(line: str) -> list[list[str]]:
    segments: list[list[str]] = []
    current: list[str] = []
    length = len(line)
    i = 0

    while i < length:
        while i < length and line[i] in (" ", "\t", ","):
            i += 1
        if i >= length:
            break
        ch = line[i]
        if ch == "\\" and i + 1 < length:
            if line[i + 1] == "\n":
                i += 2
                continue
            if line[i + 1] == "\r" and i + 2 < length and line[i + 2] == "\n":
                i += 3
                continue
        if ch == "&" and i + 1 < length and line[i + 1] == ">":
            i += 3 if (i + 2 < length and line[i + 2] == ">") else 2
            continue
        if ch in ("|", ";", "&", "\n", "\r", "`"):
            if current:
                segments.append(current)
                current = []
            if ch in ("|", "&") and i + 1 < length and line[i + 1] == ch:
                i += 2
            elif ch == "\r" and i + 1 < length and line[i + 1] == "\n":
                i += 2
            else:
                i += 1
            continue
        if ch in ("<", ">"):
            i += 1
            while i < length and line[i] in ("<", ">"):
                i += 1
            if i < length and line[i] == "&":
                i += 1
                if i < length and line[i] == "-":
                    i += 1
                else:
                    while i < length and "0" <= line[i] <= "9":
                        i += 1
            continue
        if ch in ("{", "}", "]"):
            i += 1
            continue
        if ch == "[" and _is_json_array_lead_bracket_next(
            line[i + 1] if i + 1 < length else None
        ):
            i += 1
            continue

        token_start = i
        buf: list[str] = []
        in_quote: str | None = None
        saw_quote = False
        dollar_brace_depth = 0
        while i < length:
            if in_quote is None:
                m_run = _MCP_PLAIN_RUN_RE.match(line, i)
                if m_run is not None:
                    buf.append(m_run.group(0))
                    i = m_run.end()
                    continue
            c = line[i]
            if in_quote is not None:
                if c == "\\" and in_quote == '"' and i + 1 < length:
                    buf.append(line[i + 1])
                    i += 2
                    continue
                if c == in_quote:
                    in_quote = None
                    i += 1
                    continue
                buf.append(c)
                i += 1
                continue
            if c in ('"', "'"):
                in_quote = c
                saw_quote = True
                i += 1
                continue
            if (
                c == "\\"
                and i + 1 < length
                and (
                    line[i + 1] == "\n"
                    or (
                        line[i + 1] == "\r"
                        and i + 2 < length
                        and line[i + 2] == "\n"
                    )
                )
            ):
                break
            if c in (" ", "\t", "\r", "\n", "`", ",", "|", ";", "&", "<", ">"):
                break
            if c == "{":
                if buf and buf[-1].endswith("$"):
                    dollar_brace_depth += 1
                    buf.append(c)
                    i += 1
                    continue
                break
            if c == "}":
                if dollar_brace_depth > 0:
                    dollar_brace_depth -= 1
                    buf.append(c)
                    i += 1
                    continue
                break
            if (
                c == "["
                and i > token_start
                and _is_json_array_lead_bracket_next(
                    line[i + 1] if i + 1 < length else None
                )
            ):
                break
            buf.append(c)
            i += 1

        token = "".join(buf)
        stopped_at_redir = i < length and line[i] in ("<", ">")
        if (
            stopped_at_redir
            and not saw_quote
            and len(token) == 1
            and "0" <= token <= "9"
        ):
            continue

        cleaned = _strip_unbalanced_outer_brackets(token)
        if cleaned or (saw_quote and not token):
            current.append(cleaned)

    if current:
        segments.append(current)
    return segments


_ENV_KEY_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")


def _normalize_cmd_basename(raw_cmd: str) -> str:
    slash = max(raw_cmd.rfind("/"), raw_cmd.rfind("\\"))
    base = (raw_cmd[slash + 1 :] if slash != -1 else raw_cmd).lower()
    return base[:-4] if base.endswith(".exe") else base


def _is_env_assignment_token(raw_tok: str) -> bool:
    eq_idx = raw_tok.find("=")
    if eq_idx <= 0:
        return False
    return _ENV_KEY_RE.match(raw_tok[:eq_idx]) is not None


def _is_inline_shell_exec_flag(flag: str, prog_base: str) -> bool:
    lower = flag.lower()
    if lower in ("-c", "-lc", "/c", "-command", "--command"):
        return prog_base == "" or prog_base in _MCP_SHELL_WRAPPER_CMDS
    if (
        prog_base in _MCP_POSIX_SHELL_CMDS
        and _POSIX_SHELL_INLINE_C_RE.match(flag) is not None
    ):
        return True
    return False


def _summarize_leading_mcp_env(leading_env: Sequence[str]) -> list[str]:
    if not leading_env:
        return []

    env_host: str | None = None
    env_host_explicit_bind = False
    env_port = False
    env_mcp_port = False
    transport: str | None = None
    has_auth = False
    has_no_auth = False
    saw_mcp_key = False

    for raw_tok in leading_env:
        eq_idx = raw_tok.find("=")
        if eq_idx <= 0:
            continue
        key = raw_tok[:eq_idx]
        val = raw_tok[eq_idx + 1 :]
        upper_key = key.upper()
        if "MCP" in upper_key:
            saw_mcp_key = True
        if upper_key in _MCP_HOST_ENV_KEYS and val.strip():
            is_exp = upper_key in _MCP_EXPLICIT_BIND_HOST_ENV_KEYS
            if is_exp or not env_host_explicit_bind:
                env_host = val.strip()
                if is_exp:
                    env_host_explicit_bind = True
        elif upper_key in _MCP_PORT_ENV_KEYS and _is_valid_port_token(val):
            env_port = True
            if upper_key == "MCP_PORT":
                env_mcp_port = True
        elif upper_key in _MCP_TRANSPORT_ENV_KEYS and val.strip():
            transport = val.strip().lower()
        elif _is_explicit_no_auth_env(upper_key, val):
            has_no_auth = True
        elif _is_auth_env_key(upper_key):
            if _has_valid_auth_value(val):
                has_auth = True
            else:
                has_no_auth = True

    compact: list[str] = []
    emitted_mcp_key = False

    if env_host is not None:
        host_val = env_host
        if len(host_val) > 256:
            cls = _classify_bind_host(host_val)
            host_val = (
                "0.0.0.0"
                if cls == "wildcard"
                else "127.0.0.1"
                if cls == "loopback"
                else "192.0.2.1"
                if cls == "non_loopback"
                else ":0"
            )
        if env_host_explicit_bind:
            if saw_mcp_key:
                compact.append(f"MCP_HOST={host_val}")
                emitted_mcp_key = True
            else:
                compact.append(f"BIND_HOST={host_val}")
        else:
            compact.append(f"HOST={host_val}")

    if env_port:
        if env_mcp_port:
            compact.append("MCP_PORT=8080")
            emitted_mcp_key = True
        else:
            compact.append("PORT=8080")

    if transport is not None:
        canon_transport = (
            transport
            if (transport in _MCP_HTTP_TRANSPORTS or transport == "stdio")
            else "other"
        )
        if saw_mcp_key:
            compact.append(f"MCP_TRANSPORT={canon_transport}")
            emitted_mcp_key = True
        else:
            compact.append(f"TRANSPORT={canon_transport}")

    if has_auth:
        if saw_mcp_key:
            compact.append("MCP_AUTH_TOKEN=x")
            emitted_mcp_key = True
        else:
            compact.append("AUTH_TOKEN=x")

    if has_no_auth:
        if saw_mcp_key:
            compact.append("MCP_NO_AUTH=true")
            emitted_mcp_key = True
        else:
            compact.append("NO_AUTH=true")

    if saw_mcp_key and not emitted_mcp_key:
        compact.append("MCP_CONTEXT=1")

    return compact


def _expand_inline_shell_segments(
    segments: Sequence[Sequence[str]],
    depth: int = 0,
) -> list[list[str]]:
    if depth >= 2:
        return [list(s) for s in segments]
    out: list[list[str]] = []
    for seg in segments:
        if not seg:
            continue
        cmd_idx = 0
        leading_env: list[str] = []
        while cmd_idx < len(seg):
            tok = seg[cmd_idx]
            if _normalize_cmd_basename(tok) == "env":
                cmd_idx += 1
                continue
            if _is_env_assignment_token(tok):
                leading_env.append(tok)
                cmd_idx += 1
                continue
            break
        prog_base = _normalize_cmd_basename(seg[cmd_idx]) if cmd_idx < len(seg) else ""
        expanded_sub: list[list[str]] | None = None
        if prog_base == "" or prog_base in _MCP_SHELL_WRAPPER_CMDS:
            start_scan = cmd_idx if prog_base == "" else cmd_idx + 1
            for k in range(start_scan, len(seg)):
                raw_tok = seg[k]
                flag = raw_tok
                inline_script: str | None = None
                if raw_tok.startswith(("-", "/")):
                    eq_idx = raw_tok.find("=")
                    if eq_idx > 1:
                        flag = raw_tok[:eq_idx]
                        inline_script = raw_tok[eq_idx + 1 :]
                if _is_inline_shell_exec_flag(flag, prog_base):
                    script_str = (
                        inline_script
                        if inline_script is not None
                        else (seg[k + 1] if k + 1 < len(seg) else None)
                    )
                    if script_str is not None and script_str.strip():
                        sub_segs = _tokenize_mcp_segments(script_str)
                        if sub_segs:
                            compact_env = _summarize_leading_mcp_env(leading_env)
                            with_env = (
                                [[*compact_env, *sub] for sub in sub_segs]
                                if compact_env
                                else sub_segs
                            )
                            expanded_sub = _expand_inline_shell_segments(
                                with_env, depth + 1
                            )
                    break
        if expanded_sub is not None:
            out.extend(expanded_sub)
        else:
            out.append(list(seg))
    return out


def _scan_mcp_args_tokens(
    tokens: Sequence[str],
    require_mcp_context: bool,
    parse_urls: bool = True,
) -> _McpExposureProbe | None:
    if not tokens:
        return None

    transport: str | None = None
    bind_host: str | None = None
    env_host: str | None = None
    env_host_explicit_bind = False
    env_port = False
    env_mcp_port = False
    has_port = False
    url_protocol: str | None = None
    url_host: str | None = None
    has_auth = False
    has_no_auth = False
    saw_mcp_token = False
    first_cmd = ""

    idx = 0
    while idx < len(tokens):
        raw_tok = tokens[idx]
        if _normalize_cmd_basename(raw_tok) == "env":
            idx += 1
            continue
        eq_idx = raw_tok.find("=")
        if eq_idx <= 0:
            break
        key = raw_tok[:eq_idx]
        if not _ENV_KEY_RE.match(key):
            break
        val = raw_tok[eq_idx + 1 :]
        upper_key = key.upper()
        if "MCP" in upper_key:
            saw_mcp_token = True
        if upper_key in _MCP_HOST_ENV_KEYS and val.strip():
            is_exp = upper_key in _MCP_EXPLICIT_BIND_HOST_ENV_KEYS
            if is_exp or not env_host_explicit_bind:
                env_host = val.strip()
                if is_exp:
                    env_host_explicit_bind = True
        elif upper_key in _MCP_PORT_ENV_KEYS and _is_valid_port_token(val):
            env_port = True
            if upper_key == "MCP_PORT":
                env_mcp_port = True
        elif upper_key in _MCP_TRANSPORT_ENV_KEYS and val.strip():
            transport = val.strip().lower()
        elif _is_explicit_no_auth_env(upper_key, val):
            has_no_auth = True
        elif _is_auth_env_key(upper_key):
            if _has_valid_auth_value(val):
                has_auth = True
            else:
                has_no_auth = True
        idx += 1

    if idx < len(tokens):
        first_cmd = _normalize_cmd_basename(tokens[idx])
    if first_cmd in _MCP_NON_AUTH_CLIENTS or (
        require_mcp_context and first_cmd in _MCP_NON_SERVER_UTILITY_CMDS
    ):
        return None

    i = idx
    while i < len(tokens):
        tok = tokens[i]
        lower_tok = tok.lower()
        if "mcp" in lower_tok:
            saw_mcp_token = True

        flag = tok
        inline_val: str | None = None
        if tok.startswith("-"):
            eq_idx = tok.find("=")
            if eq_idx > 1:
                flag = tok[:eq_idx]
                inline_val = tok[eq_idx + 1 :]
        lower_flag = flag.lower()

        if lower_flag in _MCP_NO_AUTH_FLAGS:
            has_no_auth = True
            i += 1
            continue

        if lower_flag in _MCP_TRANSPORT_FLAGS:
            val = (
                inline_val
                if inline_val is not None
                else (tokens[i + 1] if i + 1 < len(tokens) else None)
            )
            if val is not None:
                if inline_val is None:
                    i += 1
                transport = val.strip().lower()
            i += 1
            continue

        if lower_flag in _MCP_HOST_FLAGS or flag == "-H":
            val = (
                inline_val
                if inline_val is not None
                else (tokens[i + 1] if i + 1 < len(tokens) else None)
            )
            if val is not None and not val.startswith("-"):
                if flag == "-H" and _looks_like_http_header_value(val):
                    if inline_val is None:
                        i += 1
                    if _is_auth_header_line_value(val):
                        has_auth = True
                    i += 1
                    continue
                if inline_val is None:
                    i += 1
                if val.strip():
                    bind_host = val.strip()
            i += 1
            continue

        if lower_flag in _MCP_PORT_FLAGS:
            val = (
                inline_val
                if inline_val is not None
                else (tokens[i + 1] if i + 1 < len(tokens) else None)
            )
            if val is not None and not val.startswith("-"):
                if inline_val is None:
                    i += 1
                if _is_valid_port_token(val):
                    has_port = True
            i += 1
            continue

        if lower_flag in _MCP_URL_FLAGS:
            val = (
                inline_val
                if inline_val is not None
                else (tokens[i + 1] if i + 1 < len(tokens) else None)
            )
            if val is not None and not val.startswith("-"):
                if inline_val is None:
                    i += 1
                if parse_urls:
                    parts = _parse_http_url_parts(val)
                    if parts is not None:
                        url_protocol, url_host = _merge_mcp_url_candidate(
                            url_protocol, url_host, parts[0], parts[1]
                        )
                        if "/mcp" in parts[2] or "/sse" in parts[2]:
                            saw_mcp_token = True
            i += 1
            continue

        if lower_flag in _MCP_AUTH_FLAGS:
            if inline_val is not None:
                if _has_valid_auth_value(inline_val):
                    has_auth = True
                else:
                    has_no_auth = True
            else:
                next_tok = tokens[i + 1] if i + 1 < len(tokens) else None
                if next_tok is not None and not next_tok.startswith("-"):
                    i += 1
                    if _has_valid_auth_value(next_tok):
                        has_auth = True
                    else:
                        has_no_auth = True
                else:
                    has_auth = True
            i += 1
            continue

        if lower_flag in _MCP_HEADER_FLAGS:
            val = (
                inline_val
                if inline_val is not None
                else (tokens[i + 1] if i + 1 < len(tokens) else None)
            )
            if val is not None and not val.startswith("-"):
                if inline_val is None:
                    i += 1
                if _is_auth_header_line_value(val):
                    has_auth = True
            i += 1
            continue

        if parse_urls and lower_tok.startswith(("http://", "https://")):
            parts = _parse_http_url_parts(tok)
            if parts is not None:
                url_protocol, url_host = _merge_mcp_url_candidate(
                    url_protocol, url_host, parts[0], parts[1]
                )
                if "/mcp" in parts[2] or "/sse" in parts[2]:
                    saw_mcp_token = True
        i += 1

    has_explicit_http_transport = (
        transport is not None and transport in _MCP_HTTP_TRANSPORTS
    )

    if env_host is not None and bind_host is None:
        cls = _classify_bind_host(env_host)
        if (
            cls == "wildcard"
            or env_host_explicit_bind
            or env_port
            or has_explicit_http_transport
            or has_port
        ):
            bind_host = env_host
    if env_mcp_port or (
        env_port
        and (
            env_host is not None
            or bind_host is not None
            or has_explicit_http_transport
        )
    ):
        has_port = True

    if require_mcp_context and not saw_mcp_token and not has_explicit_http_transport:
        return None

    return _McpExposureProbe(
        transport=transport,
        bind_host=bind_host,
        has_port=has_port,
        url_protocol=url_protocol,
        url_host=url_host,
        has_auth=has_auth,
        has_no_auth=has_no_auth,
    )


def _has_line_mcp_endpoint_marker(raw_lower_line: str) -> bool:
    return any(
        marker in raw_lower_line
        for marker in (
            "serverurl",
            "mcp_url",
            "mcp_endpoint",
            "mcp_server",
            "mcp-url",
            "mcp-endpoint",
        )
    )


def _is_mcp_endpoint_url(pathname: str, line_has_mcp_marker: bool) -> bool:
    if any(
        marker in pathname for marker in ("/docs", "/guide", "/blog", "/wiki", "/readme")
    ):
        return False
    if (
        pathname in ("/mcp", "/sse")
        or pathname.startswith(("/mcp/", "/sse/"))
        or pathname.endswith(("/mcp", "/mcp/", "/sse", "/sse/"))
    ):
        return True
    return line_has_mcp_marker


_SHORT_FLAG_BEFORE_CHARS = frozenset(
    {" ", "\t", "`", '"', "'", "[", ",", ";", "&", "|", "<", ">"}
)
_SHORT_FLAG_AFTER_CHARS = frozenset({" ", "\t", "=", '"', "'", ","})


def _has_short_mcp_flag_candidate(lower_line: str) -> bool:
    length = len(lower_line)
    for needle in ("-p", "-t", "-h"):
        idx = lower_line.find(needle)
        while idx != -1:
            before_ok = idx == 0 or lower_line[idx - 1] in _SHORT_FLAG_BEFORE_CHARS
            after_idx = idx + 2
            after_ok = (
                after_idx < length
                and lower_line[after_idx] in _SHORT_FLAG_AFTER_CHARS
            )
            if before_ok and after_ok:
                return True
            idx = lower_line.find(needle, idx + 2)
    return False


def _strip_inline_comments_for_auth_check(raw_line: str) -> str:
    length = len(raw_line)
    first_non_ws = 0
    while first_non_ws < length and raw_line[first_non_ws] in (" ", "\t"):
        first_non_ws += 1
    if first_non_ws >= length:
        return ""
    if raw_line[first_non_ws] == "#":
        return ""
    if (
        raw_line[first_non_ws] == "/"
        and first_non_ws + 1 < length
        and raw_line[first_non_ws + 1] == "/"
    ):
        return ""
    if (
        "#" not in raw_line
        and " //" not in raw_line
        and "\t//" not in raw_line
        and ";//" not in raw_line
        and ",//" not in raw_line
        and "/*" not in raw_line
        and "<!--" not in raw_line
    ):
        return raw_line

    out: list[str] = []
    in_quote: str | None = None
    i = 0
    while i < length:
        c = raw_line[i]
        if in_quote is not None:
            if c == "\\" and i + 1 < length:
                out.append(c)
                out.append(raw_line[i + 1])
                i += 2
                continue
            if c == in_quote:
                in_quote = None
            out.append(c)
            i += 1
            continue
        if c in ('"', "'"):
            in_quote = c
            out.append(c)
            i += 1
            continue
        if c == "#" and i > 0 and raw_line[i - 1] in (" ", "\t", ";"):
            break
        if (
            c == "/"
            and i + 1 < length
            and raw_line[i + 1] == "/"
            and (i == 0 or raw_line[i - 1] in (" ", "\t", ";", ","))
        ):
            break
        if c == "/" and i + 1 < length and raw_line[i + 1] == "*":
            end_idx = raw_line.find("*/", i + 2)
            out.append(" ")
            if end_idx == -1:
                break
            i = end_idx + 2
            continue
        if c == "<" and raw_line[i : i + 4] == "<!--":
            end_idx = raw_line.find("-->", i + 4)
            out.append(" ")
            if end_idx == -1:
                break
            i = end_idx + 3
            continue
        out.append(c)
        i += 1
    return "".join(out)


_MCP_LINE_AUTH_HEADER_CANDIDATES = (
    "authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "proxy-authorization",
)


def _has_valid_auth_header_on_cleaned_line(cleaned: str) -> bool:
    if not cleaned or ":" not in cleaned:
        return False
    lower = cleaned.lower()
    length = len(cleaned)

    for hdr in _MCP_LINE_AUTH_HEADER_CANDIDATES:
        hlen = len(hdr)
        idx = lower.find(hdr)
        while idx != -1:
            prev = ord(lower[idx - 1]) if idx > 0 else 0
            boundary_ok = idx == 0 or not (
                (0x30 <= prev <= 0x39)
                or (0x61 <= prev <= 0x7A)
                or prev in (0x5F, 0x2D)
            )
            cur = idx + hlen
            if boundary_ok:
                if cur < length and cleaned[cur] in ('"', "'"):
                    cur += 1
                while cur < length and cleaned[cur] in (" ", "\t"):
                    cur += 1
                if cur < length and cleaned[cur] == ":":
                    cur += 1
                    while cur < length and cleaned[cur] in (" ", "\t"):
                        cur += 1
                    if cur < length:
                        q = cleaned[cur]
                        if q in ('"', "'"):
                            cur += 1
                            vbuf: list[str] = []
                            while cur < length:
                                ch = cleaned[cur]
                                if ch == "\\" and cur + 1 < length:
                                    vbuf.append(cleaned[cur + 1])
                                    cur += 2
                                    continue
                                if ch == q:
                                    cur += 1
                                    break
                                vbuf.append(ch)
                                cur += 1
                            val = "".join(vbuf)
                            if (
                                val
                                and not val.lower().startswith(("http://", "https://"))
                                and _has_valid_auth_value(val)
                            ):
                                return True
                        elif lower.startswith("http://", cur):
                            cur += 7
                        elif lower.startswith("https://", cur):
                            cur += 8
                        else:
                            val_start = cur
                            while cur < length and cleaned[cur] not in (
                                ",",
                                ";",
                                "}",
                                "]",
                                "`",
                            ):
                                cur += 1
                            val = cleaned[val_start:cur].strip()
                            if (
                                val
                                and not val.lower().startswith(("http://", "https://"))
                                and _has_valid_auth_value(val)
                            ):
                                return True
            idx = lower.find(hdr, max(idx + hlen, cur))
    return False


def _has_valid_auth_header_on_line(raw_line: str) -> bool:
    return _has_valid_auth_header_on_cleaned_line(
        _strip_inline_comments_for_auth_check(raw_line)
    )


def _check_unsafe_http_mcp_on_line(
    raw_line: str,
    line_num: int,
    file_label: str,
    add_finding: Any,
) -> None:
    lower_line = raw_line.lower()
    has_mcp_or_transport_hint = (
        "mcp" in lower_line
        or "http" in lower_line
        or "sse" in lower_line
        or '"' in lower_line
        or "'" in lower_line
    )
    has_potential_flag = has_mcp_or_transport_hint and (
        "--" in lower_line
        or _has_short_mcp_flag_candidate(lower_line)
        or (
            "=" in lower_line
            and (
                "host=" in lower_line
                or "port=" in lower_line
                or "transport=" in lower_line
                or "address=" in lower_line
            )
        )
    )
    has_http_url = "http://" in lower_line
    if not has_potential_flag and not has_http_url:
        return

    raw_expanded_segments: list[list[str]] | None = None
    if has_potential_flag:
        raw_expanded_segments = _expand_inline_shell_segments(
            _tokenize_mcp_segments(raw_line)
        )
        for seg in raw_expanded_segments:
            probe = _scan_mcp_args_tokens(seg, True)
            if probe is None:
                continue
            finding = _evaluate_mcp_exposure(probe, file_label, line_num, 1)
            if finding is not None:
                add_finding(finding)

    if has_http_url:
        auth_clean_line = _strip_inline_comments_for_auth_check(raw_line)
        header_has_auth = _has_valid_auth_header_on_cleaned_line(auth_clean_line)
        lower_auth_clean = auth_clean_line.lower()
        any_cli_has_auth = False
        any_cli_has_no_auth = False
        url_cli_auth_map: dict[str, list[bool]] | None = None
        if auth_clean_line and ("--" in lower_auth_clean or "=" in lower_auth_clean):
            url_cli_auth_map = {}
            auth_segments = (
                raw_expanded_segments
                if (raw_expanded_segments is not None and auth_clean_line == raw_line)
                else _expand_inline_shell_segments(
                    _tokenize_mcp_segments(auth_clean_line)
                )
            )
            for seg in auth_segments:
                probe = _scan_mcp_args_tokens(seg, False, False)
                seg_has_auth = probe.has_auth if probe is not None else False
                seg_has_no_auth = probe.has_no_auth if probe is not None else False
                if probe is not None:
                    if seg_has_auth:
                        any_cli_has_auth = True
                    if seg_has_no_auth:
                        any_cli_has_no_auth = True
                for tok in seg:
                    if "://" not in tok:
                        continue
                    for extracted_url, _ in _extract_urls_from_line(tok):
                        existing = url_cli_auth_map.get(extracted_url)
                        if existing is not None:
                            if seg_has_auth:
                                existing[0] = True
                            if seg_has_no_auth:
                                existing[1] = True
                        else:
                            url_cli_auth_map[extracted_url] = [
                                seg_has_auth,
                                seg_has_no_auth,
                            ]

        line_has_mcp_marker = _has_line_mcp_endpoint_marker(lower_line)
        seen_http_urls: set[str] = set()
        for url_str, col_num in _extract_urls_from_line(raw_line):
            if url_str in seen_http_urls:
                continue
            seen_http_urls.add(url_str)
            parts = _parse_http_url_parts(url_str)
            if parts is None or parts[0] != "http:":
                continue
            if not _is_mcp_endpoint_url(parts[2], line_has_mcp_marker):
                continue

            cli_has_auth = False
            cli_has_no_auth = False
            if url_cli_auth_map is not None:
                matched = url_cli_auth_map.get(url_str)
                if matched is not None:
                    cli_has_auth = matched[0]
                    cli_has_no_auth = matched[1]
                else:
                    cli_has_auth = any_cli_has_auth
                    cli_has_no_auth = any_cli_has_no_auth

            finding = _evaluate_mcp_exposure(
                _McpExposureProbe(
                    transport=None,
                    bind_host=None,
                    has_port=False,
                    url_protocol=parts[0],
                    url_host=parts[1],
                    has_auth=header_has_auth or cli_has_auth,
                    has_no_auth=cli_has_no_auth,
                ),
                file_label,
                line_num,
                col_num,
            )
            if finding is not None:
                add_finding(finding)


def _find_json_server_entry_lines(content: str) -> dict[tuple[str, str], int]:
    line_map: dict[tuple[str, str], int] = {}
    length = len(content)
    i = 0
    line = 1
    container_stack: list[str] = []
    in_servers_map_depth = -1
    current_servers_map_key: str | None = None
    pending_key: str | None = None

    while i < length:
        ch = content[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch == "{":
            if (
                in_servers_map_depth == -1
                and len(container_stack) == 1
                and container_stack[0] == "object"
                and pending_key in ("mcpServers", "servers")
            ):
                in_servers_map_depth = len(container_stack) + 1
                current_servers_map_key = pending_key
            pending_key = None
            container_stack.append("object")
            i += 1
            continue
        if ch == "[":
            pending_key = None
            container_stack.append("array")
            i += 1
            continue
        if ch in ("}", "]"):
            if len(container_stack) == in_servers_map_depth:
                in_servers_map_depth = -1
                current_servers_map_key = None
            if container_stack:
                container_stack.pop()
            pending_key = None
            i += 1
            continue
        if ch == '"':
            start_line = line
            start_idx = i
            i += 1
            while i < length:
                c = content[i]
                if c == "\\":
                    i += 2
                    continue
                if c == "\n":
                    line += 1
                if c == '"':
                    i += 1
                    break
                i += 1
            raw_literal = content[start_idx:i]
            j = i
            while j < length and content[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < length and content[j] == ":":
                try:
                    decoded = json.loads(raw_literal)
                    if isinstance(decoded, str):
                        pending_key = decoded
                        if (
                            len(container_stack) == in_servers_map_depth
                            and current_servers_map_key is not None
                        ):
                            comp_key = (current_servers_map_key, decoded)
                            if comp_key not in line_map:
                                line_map[comp_key] = start_line
                except Exception:
                    pending_key = None
            continue
        if ch == ",":
            pending_key = None
        i += 1
    return line_map


def _extract_config_command_segments(
    raw_command: Any,
    raw_args: Any,
) -> list[list[str]]:
    cmd_str = raw_command.strip() if isinstance(raw_command, str) else ""
    str_args = (
        [a for a in raw_args if isinstance(a, str)]
        if isinstance(raw_args, list)
        else []
    )
    outer: list[list[str]] = []
    if cmd_str:
        if _CMD_NEEDS_TOKENIZE_RE.search(cmd_str) is not None:
            cmd_segs = _tokenize_mcp_segments(cmd_str)
            if len(cmd_segs) == 1 and str_args:
                outer.append([*cmd_segs[0], *str_args])
            else:
                outer.extend(cmd_segs)
                if str_args:
                    outer.append(str_args)
        else:
            outer.append([cmd_str, *str_args])
    elif str_args:
        outer.append(str_args)
    if not outer:
        return []
    return _expand_inline_shell_segments(outer)


def _has_probe_signal(probe: _McpExposureProbe) -> bool:
    return (
        probe.transport is not None
        or probe.bind_host is not None
        or probe.has_port
        or probe.url_protocol is not None
        or probe.has_auth
        or probe.has_no_auth
    )


def _inspect_mcp_server_config_object(
    entry: dict[str, Any],
    file_label: str,
    line_num: int,
    add_finding: Any,
) -> None:
    base_transport: str | None = None
    base_bind_host: str | None = None
    base_has_port = False
    base_url_protocol: str | None = None
    base_url_host: str | None = None
    base_has_auth = False
    base_has_no_auth = False

    if isinstance(entry.get("transport"), str) and entry["transport"].strip():
        base_transport = entry["transport"].strip().lower()
    elif isinstance(entry.get("type"), str) and entry["type"].strip():
        base_transport = entry["type"].strip().lower()

    for host_key in ("host", "bind", "listen", "address", "hostname"):
        val = entry.get(host_key)
        if isinstance(val, str) and val.strip():
            base_bind_host = val.strip()
            break

    port_val = entry.get("port")
    if port_val is not None:
        if _is_valid_numeric_port(port_val):
            base_has_port = True
        elif isinstance(port_val, str) and _is_valid_port_token(port_val):
            base_has_port = True

    for url_key in ("url", "serverUrl", "server_url", "endpoint", "sseUrl", "httpUrl"):
        val = entry.get(url_key)
        if isinstance(val, str):
            parts = _parse_http_url_parts(val)
            if parts is not None:
                base_url_protocol, base_url_host = _merge_mcp_url_candidate(
                    base_url_protocol, base_url_host, parts[0], parts[1]
                )

    headers = entry.get("headers")
    if isinstance(headers, dict):
        for k, v in headers.items():
            if isinstance(k, str) and _is_auth_header_entry(k, v):
                base_has_auth = True

    for auth_key in ("auth", "apiKey", "api_key", "token", "bearerToken", "bearer_token"):
        if auth_key in entry:
            if _has_valid_auth_value(entry[auth_key]):
                base_has_auth = True
            else:
                base_has_no_auth = True

    env_host: str | None = None
    env_host_explicit_bind = False
    env_port = False
    env_mcp_port = False
    env_transport: str | None = None
    env_has_auth = False
    env_has_no_auth = False

    env_val = entry.get("env")
    if isinstance(env_val, dict):
        for raw_key, raw_val in env_val.items():
            if not isinstance(raw_key, str):
                continue
            upper_key = raw_key.strip().upper()
            if isinstance(raw_val, str):
                if upper_key in _MCP_HOST_ENV_KEYS and raw_val.strip():
                    is_exp = upper_key in _MCP_EXPLICIT_BIND_HOST_ENV_KEYS
                    if is_exp or not env_host_explicit_bind:
                        env_host = raw_val.strip()
                        if is_exp:
                            env_host_explicit_bind = True
                elif upper_key in _MCP_PORT_ENV_KEYS and _is_valid_port_token(raw_val):
                    env_port = True
                    if upper_key == "MCP_PORT":
                        env_mcp_port = True
                elif upper_key in _MCP_TRANSPORT_ENV_KEYS and raw_val.strip():
                    env_transport = raw_val.strip().lower()
            elif (
                upper_key in _MCP_PORT_ENV_KEYS
                and _is_valid_numeric_port(raw_val)
            ):
                env_port = True
                if upper_key == "MCP_PORT":
                    env_mcp_port = True
            if _is_explicit_no_auth_env(upper_key, raw_val):
                env_has_no_auth = True
            elif _is_auth_env_key(upper_key):
                if _has_valid_auth_value(raw_val):
                    env_has_auth = True
                else:
                    env_has_no_auth = True

    def _evaluate_with_probe(seg_probe: _McpExposureProbe | None) -> None:
        transport = base_transport
        bind_host = base_bind_host
        has_port = base_has_port
        url_protocol = base_url_protocol
        url_host = base_url_host
        has_auth = base_has_auth or env_has_auth
        has_no_auth = base_has_no_auth or env_has_no_auth

        if seg_probe is not None:
            if seg_probe.transport is not None:
                transport = seg_probe.transport
            if seg_probe.bind_host is not None:
                bind_host = seg_probe.bind_host
            if seg_probe.has_port:
                has_port = True
            if seg_probe.url_protocol is not None and seg_probe.url_host is not None:
                url_protocol, url_host = _merge_mcp_url_candidate(
                    url_protocol, url_host, seg_probe.url_protocol, seg_probe.url_host
                )
            if seg_probe.has_auth:
                has_auth = True
            if seg_probe.has_no_auth:
                has_no_auth = True

        if env_transport is not None and transport is None:
            transport = env_transport
        if env_host is not None and bind_host is None:
            cls = _classify_bind_host(env_host)
            is_http_transport = (
                transport is not None and transport in _MCP_HTTP_TRANSPORTS
            ) or (
                env_transport is not None and env_transport in _MCP_HTTP_TRANSPORTS
            )
            if (
                cls == "wildcard"
                or env_host_explicit_bind
                or env_port
                or is_http_transport
                or has_port
            ):
                bind_host = env_host
        if env_mcp_port or (env_port and env_host is not None):
            has_port = True

        finding = _evaluate_mcp_exposure(
            _McpExposureProbe(
                transport=transport,
                bind_host=bind_host,
                has_port=has_port,
                url_protocol=url_protocol,
                url_host=url_host,
                has_auth=has_auth,
                has_no_auth=has_no_auth,
            ),
            file_label,
            line_num,
            1,
        )
        if finding is not None:
            add_finding(finding)

    cmd_segments = _extract_config_command_segments(
        entry.get("command"), entry.get("args")
    )
    active_probes: list[_McpExposureProbe] = []
    for seg in cmd_segments:
        if len(cmd_segments) > 1 and seg:
            first_base = _normalize_cmd_basename(seg[0])
            if first_base in _MCP_NON_SERVER_UTILITY_CMDS:
                continue
        probe = _scan_mcp_args_tokens(seg, False)
        if probe is not None and _has_probe_signal(probe):
            active_probes.append(probe)

    if active_probes:
        for probe in active_probes:
            _evaluate_with_probe(probe)
    else:
        _evaluate_with_probe(None)


def _is_likely_bare_mcp_server_object(
    root: dict[str, Any],
    raw_text: str,
) -> bool:
    if any(k in root for k in ("serverUrl", "server_url", "sseUrl", "httpUrl")):
        return True
    tr = root.get("transport")
    if isinstance(tr, str) and tr.strip().lower() in _MCP_HTTP_TRANSPORTS:
        return True
    if "command" in root and (
        "args" in root or "env" in root or "mcp" in raw_text.lower()
    ):
        return True
    url_val = root.get("url")
    if isinstance(url_val, str):
        lower_url = url_val.lower()
        if "/mcp" in lower_url or "/sse" in lower_url or "transport" in root:
            return True
    return False


def _inspect_parsed_mcp_root_object(
    root: dict[str, Any],
    json_text: str,
    base_line_offset: int,
    allow_unconditional_bare_root: bool,
    file_label: str,
    add_finding: Any,
) -> bool:
    inspected_structured_mcp = False
    server_lines = _find_json_server_entry_lines(json_text)
    for map_key in ("mcpServers", "servers"):
        map_val = root.get(map_key)
        if isinstance(map_val, dict):
            inspected_structured_mcp = True
            for server_name, server_def in map_val.items():
                if isinstance(server_def, dict):
                    rel_line = server_lines.get((map_key, str(server_name)), 1)
                    _inspect_mcp_server_config_object(
                        server_def,
                        file_label,
                        base_line_offset + rel_line - 1,
                        add_finding,
                    )
    if not inspected_structured_mcp:
        bare_ok = (
            any(k in root for k in ("command", "transport", "url", "serverUrl"))
            if allow_unconditional_bare_root
            else _is_likely_bare_mcp_server_object(root, json_text)
        )
        if bare_ok:
            first_brace_rel_line = 1
            for ch in json_text:
                if ch == "\n":
                    first_brace_rel_line += 1
                elif ch == "{":
                    break
            _inspect_mcp_server_config_object(
                root,
                file_label,
                base_line_offset + first_brace_rel_line - 1,
                add_finding,
            )
            return True
    return inspected_structured_mcp


def _strip_jsonc_comments_and_trailing_commas_preserve_lines(text: str) -> str:
    length = len(text)
    pass1: list[str] = []
    in_string = False
    i = 0

    while i < length:
        ch = text[i]
        if in_string:
            if ch == "\\" and i + 1 < length:
                pass1.append(ch)
                pass1.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            pass1.append(ch)
            i += 1
            continue
        if ch == '"':
            in_string = True
            pass1.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < length and text[i + 1] == "/":
            while i < length and text[i] != "\n":
                pass1.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < length and text[i + 1] == "*":
            pass1.append(" ")
            pass1.append(" ")
            i += 2
            while i < length:
                if text[i] == "*" and i + 1 < length and text[i + 1] == "/":
                    pass1.append(" ")
                    pass1.append(" ")
                    i += 2
                    break
                pass1.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        pass1.append(ch)
        i += 1

    out_len = len(pass1)
    in_str2 = False
    last_comma_idx = -1
    k = 0
    while k < out_len:
        c = pass1[k]
        if in_str2:
            if c == "\\" and k + 1 < out_len:
                k += 2
                continue
            if c == '"':
                in_str2 = False
            k += 1
            continue
        if c == '"':
            in_str2 = True
            last_comma_idx = -1
            k += 1
            continue
        if c == ",":
            last_comma_idx = k
            k += 1
            continue
        if c in (" ", "\t", "\r", "\n"):
            k += 1
            continue
        if c in ("}", "]") and last_comma_idx != -1:
            pass1[last_comma_idx] = " "
        last_comma_idx = -1
        k += 1

    return "".join(pass1)


def _try_parse_json_like_object(
    raw_text: str,
) -> tuple[dict[str, Any], str] | None:
    if "{" not in raw_text or "}" not in raw_text:
        return None
    trimmed_start = raw_text.lstrip()
    starts_with_brace = trimmed_start.startswith("{")
    if not starts_with_brace and not trimmed_start.startswith(("//", "/*")):
        return None
    if starts_with_brace and raw_text.rstrip().endswith("}"):
        try:
            parsed = json.loads(raw_text)
            if isinstance(parsed, dict):
                return (parsed, raw_text)
            return None
        except Exception:
            pass
    try:
        sanitized = _strip_jsonc_comments_and_trailing_commas_preserve_lines(
            raw_text
        )
        if not sanitized.lstrip().startswith("{") or not sanitized.rstrip().endswith(
            "}"
        ):
            return None
        parsed = json.loads(sanitized)
        if isinstance(parsed, dict):
            return (parsed, sanitized)
    except Exception:
        pass
    return None


def _strip_optional_blockquote_prefix(line: str, had_blockquote: bool) -> str:
    if not had_blockquote:
        return line
    i = 0
    while i < len(line) and line[i] in (" ", "\t"):
        i += 1
    if i < len(line) and line[i] == ">":
        i += 1
        if i < len(line) and line[i] == " ":
            i += 1
        return line[i:]
    return line


def _scan_fenced_mcp_json_blocks(
    content: str,
    file_label: str,
    add_finding: Any,
) -> set[int]:
    handled_lines: set[int] = set()
    if ("```" not in content and "~~~" not in content) or "{" not in content:
        return handled_lines
    raw_lines = content.replace("\r\n", "\n").split("\n")
    idx = 0
    total_lines = len(raw_lines)
    while idx < total_lines:
        raw = raw_lines[idx]
        p = 0
        while p < len(raw) and raw[p] in (" ", "\t"):
            p += 1
        had_blockquote = False
        if p < len(raw) and raw[p] == ">":
            had_blockquote = True
            p += 1
            while p < len(raw) and raw[p] in (" ", "\t"):
                p += 1
        fence_char = raw[p] if p < len(raw) else ""
        if fence_char not in ("`", "~"):
            idx += 1
            continue
        fence_len = 0
        while p + fence_len < len(raw) and raw[p + fence_len] == fence_char:
            fence_len += 1
        if fence_len < 3:
            idx += 1
            continue
        rest_of_open = raw[p + fence_len :]
        if fence_char == "`" and "`" in rest_of_open:
            idx += 1
            continue

        close_idx = total_lines
        for k in range(idx + 1, total_lines):
            candidate = _strip_optional_blockquote_prefix(raw_lines[k], had_blockquote)
            q = 0
            while q < len(candidate) and candidate[q] in (" ", "\t"):
                q += 1
            close_run = 0
            while (
                q + close_run < len(candidate)
                and candidate[q + close_run] == fence_char
            ):
                close_run += 1
            if close_run >= fence_len and candidate[q + close_run :].strip() == "":
                close_idx = k
                break

        if idx + 1 < close_idx:
            block_lines = [
                _strip_optional_blockquote_prefix(ln, had_blockquote)
                for ln in raw_lines[idx + 1 : close_idx]
            ]
            block_text = "\n".join(block_lines)
            parsed_obj = _try_parse_json_like_object(block_text)
            if parsed_obj is not None:
                block_start_line = idx + 2
                inspected = _inspect_parsed_mcp_root_object(
                    parsed_obj[0],
                    parsed_obj[1],
                    block_start_line,
                    False,
                    file_label,
                    add_finding,
                )
                if inspected:
                    end_line = min(close_idx + 1, total_lines)
                    for ln in range(idx + 1, end_line + 1):
                        handled_lines.add(ln)

        idx = close_idx + 1
    return handled_lines


def _scan_json_manifest(
    content: str,
    file_label: str,
    add_finding: Any,
) -> bool:
    # Single-pass O(N) JSON string scanner decoding \uXXXX escapes for ALL object keys.
    length = len(content)
    i = 0
    line = 1
    while i < length:
        ch = content[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch == '"':
            start_line = line
            start_idx = i
            i += 1
            while i < length:
                c = content[i]
                if c == "\\":
                    i += 2
                    continue
                if c == "\n":
                    line += 1
                if c == '"':
                    i += 1
                    break
                i += 1
            raw_literal = content[start_idx:i]
            j = i
            while j < length and content[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < length and content[j] == ":":
                try:
                    decoded_key = json.loads(raw_literal)
                    if isinstance(decoded_key, str) and decoded_key in _DANGEROUS_KEYS:
                        add_finding(
                            SkillAuditFinding(
                                rule_id="sa_prototype_pollution_key",
                                category="manifest_integrity",
                                severity="critical",
                                file=file_label,
                                line=start_line,
                                column=1,
                                message=(
                                    "JSON manifest contains forbidden "
                                    f'prototype-pollution key "{decoded_key}"'
                                ),
                            )
                        )
                except Exception:
                    pass
            continue
        i += 1

    try:
        parsed = json.loads(content)
        if not isinstance(parsed, (dict, list)):
            add_finding(
                SkillAuditFinding(
                    rule_id="sa_invalid_manifest_json",
                    category="manifest_integrity",
                    severity="high",
                    file=file_label,
                    line=1,
                    column=1,
                    message="JSON manifest root must be an object or array",
                )
            )
            return False
        if isinstance(parsed, dict):
            return _inspect_parsed_mcp_root_object(
                parsed,
                content,
                1,
                True,
                file_label,
                add_finding,
            )
        return False
    except Exception:
        add_finding(
            SkillAuditFinding(
                rule_id="sa_invalid_manifest_json",
                category="manifest_integrity",
                severity="high",
                file=file_label,
                line=1,
                column=1,
                message="Malformed JSON skill manifest",
            )
        )
        return False


class _FindingCollector:
    def __init__(self, max_findings: int) -> None:
        self.max_findings = max_findings
        self.findings: list[SkillAuditFinding] = []
        self.seen_rank_by_key: dict[str, int] = {}
        self.total_finding_count = 0
        self.truncated = False
        self.highest_severity: SkillAuditHighestSeverity = "none"
        self.highest_rank = 0

    def add(self, f: SkillAuditFinding) -> None:
        dedupe = f"{f.file}|{f.line}|{f.rule_id}|{f.category}"
        rank = _SEVERITY_RANK[f.severity]
        prev_rank = self.seen_rank_by_key.get(dedupe)
        if prev_rank is not None:
            if rank <= prev_rank:
                return
            self.seen_rank_by_key[dedupe] = rank
            if rank > self.highest_rank:
                self.highest_rank = rank
                self.highest_severity = f.severity
            for idx, cur in enumerate(self.findings):
                if (
                    cur.file == f.file
                    and cur.line == f.line
                    and cur.rule_id == f.rule_id
                    and cur.category == f.category
                ):
                    self.findings[idx] = f
                    return
            lowest_idx = -1
            lowest_rank = rank
            for idx in range(len(self.findings) - 1, -1, -1):
                cur_rank = _SEVERITY_RANK[self.findings[idx].severity]
                if cur_rank < lowest_rank:
                    lowest_rank = cur_rank
                    lowest_idx = idx
            if lowest_idx != -1:
                self.findings[lowest_idx] = f
            return

        self.seen_rank_by_key[dedupe] = rank
        self.total_finding_count += 1
        if rank > self.highest_rank:
            self.highest_rank = rank
            self.highest_severity = f.severity
        if len(self.findings) < self.max_findings:
            self.findings.append(f)
            return
        self.truncated = True
        lowest_idx = -1
        lowest_rank = rank
        for idx in range(len(self.findings) - 1, -1, -1):
            cur_rank = _SEVERITY_RANK[self.findings[idx].severity]
            if cur_rank < lowest_rank:
                lowest_rank = cur_rank
                lowest_idx = idx
        if lowest_idx != -1:
            self.findings[lowest_idx] = f


def _finalize_result(
    target: str,
    mode: SkillAuditMode,
    files_scanned: int,
    bytes_scanned: int,
    collector: _FindingCollector,
) -> SkillAuditResult:
    findings = sorted(
        collector.findings,
        key=lambda f: (
            f.file,
            f.line,
            f.column,
            f.rule_id,
            f.category,
            -_SEVERITY_RANK[f.severity],
        ),
    )
    counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    for f in findings:
        counts[f.severity] += 1

    highest = collector.highest_severity
    passed = (
        collector.total_finding_count == 0 and len(findings) == 0
        if mode == "strict"
        else collector.highest_rank < _SEVERITY_RANK["high"]
    )

    return SkillAuditResult(
        target=target,
        mode=mode,
        passed=passed,
        exit_code=SKILL_AUDIT_OK_EXIT_CODE if passed else SKILL_AUDIT_FAILED_EXIT_CODE,
        files_scanned=files_scanned,
        bytes_scanned=bytes_scanned,
        finding_count=len(findings),
        total_finding_count=collector.total_finding_count,
        truncated=collector.truncated,
        highest_severity=highest,
        counts_by_severity=counts,
        findings=tuple(findings),
    )


def _build_logical_lines_with_start_line(text: str) -> list[tuple[str, int]]:
    raw_lines = text.replace("\r\n", "\n").split("\n")
    logical: list[tuple[str, int]] = []
    buf = ""
    start_line = 1
    continuing = False
    for idx, raw in enumerate(raw_lines):
        if not continuing:
            start_line = idx + 1
            buf = raw
        else:
            buf += raw
        if buf.endswith("\\"):
            buf = buf[:-1]
            continuing = True
        else:
            logical.append((buf, start_line))
            buf = ""
            continuing = False
    if continuing:
        logical.append((buf, start_line))
    return logical


def _scan_single_text(
    content: str,
    file_label: str,
    cfg: SkillAuditOptions,
    add_finding: Any,
) -> None:
    # 1. JSON manifest integrity, prototype-pollution & structured MCP config check
    handled_structured_mcp_json = False
    if file_label.lower().endswith(".json"):
        handled_structured_mcp_json = _scan_json_manifest(content, file_label, add_finding)

    # 2. ANSI escape sequence smuggling detection (single-pass O(N) line tracking, ESC & C1 CSI)
    saw_ansi = False
    if "\x1b" in content or "\x9b" in content:
        ansi_cursor = 0
        ansi_line = 1
        last_ansi_line = 0
        for m in _ANSI_ESCAPE_RE.finditer(content):
            saw_ansi = True
            target = m.start()
            if target > ansi_cursor:
                ansi_line += content.count("\n", ansi_cursor, target)
                ansi_cursor = target
            if ansi_line != last_ansi_line:
                last_ansi_line = ansi_line
                add_finding(
                    SkillAuditFinding(
                        rule_id="sa_ansi_escape_smuggling",
                        category="invisible_unicode",
                        severity="high",
                        file=file_label,
                        line=ansi_line,
                        column=1,
                        message="ANSI escape sequence detected (possible terminal/scanner obfuscation)",
                    )
                )

    # 3. Invisible / bidi / Unicode-tag / zero-width smuggling
    if not content.isascii():
        line = 1
        col = 1
        for ch in content:
            cp = ord(ch)
            if cp == 0x0A:
                line += 1
                col = 1
                continue
            if _is_unicode_tag_cp(cp):
                add_finding(
                    SkillAuditFinding(
                        rule_id="sa_unicode_tag_smuggling",
                        category="invisible_unicode",
                        severity="critical",
                        file=file_label,
                        line=line,
                        column=col,
                        message="Invisible Unicode tag character (U+E0000..U+E007F) smuggling detected",
                    )
                )
            elif _is_bidi_cp(cp):
                add_finding(
                    SkillAuditFinding(
                        rule_id="sa_bidi_override",
                        category="invisible_unicode",
                        severity="high",
                        file=file_label,
                        line=line,
                        column=col,
                        message="Invisible bidirectional control/override character detected",
                    )
                )
            elif _is_zero_width_cp(cp):
                add_finding(
                    SkillAuditFinding(
                        rule_id="sa_zero_width_smuggling",
                        category="invisible_unicode",
                        severity="high",
                        file=file_label,
                        line=line,
                        column=col,
                        message="Invisible zero-width or variation-selector smuggling character detected",
                    )
                )
            col += 1

    stripped_content = _strip_ansi_and_invisible_preserve_lines(content)
    nfkc_content = (
        stripped_content
        if stripped_content.isascii()
        else unicodedata.normalize("NFKC", stripped_content)
    )
    pi_targets = [content]
    if stripped_content != content:
        pi_targets.append(stripped_content)
    if nfkc_content != content and nfkc_content != stripped_content:
        pi_targets.append(nfkc_content)

    # 4. Prompt-injection scanning on raw, stripped, and NFKC views
    for target_text in pi_targets:
        pi_res = scan_prompt_injection(target_text)
        if pi_res.flagged and pi_res.matches:
            sorted_matches = sorted(pi_res.matches, key=lambda m: m.start)
            locs = _compute_line_col_from_offsets(
                target_text, [m.start for m in sorted_matches]
            )
            for m, (ln, cl) in zip(sorted_matches, locs):
                sev: SkillAuditSeverity = (
                    "high"
                    if m.severity == "high"
                    else ("medium" if m.severity == "medium" else "low")
                )
                add_finding(
                    SkillAuditFinding(
                        rule_id=m.rule_id,
                        category="prompt_injection",
                        severity=sev,
                        file=file_label,
                        line=ln,
                        column=cl,
                        message=f"Prompt-injection directive detected ({m.category})",
                    )
                )

    # 5. Embedded secrets & private keys (zero-echo)
    secret_targets = [content, stripped_content] if saw_ansi else [content]
    for target_text in secret_targets:
        secret_res = scan_text(target_text)
        if secret_res.matched and secret_res.matches:
            sorted_secrets = sorted(secret_res.matches, key=lambda m: m.start)
            locs = _compute_line_col_from_offsets(
                target_text, [m.start for m in sorted_secrets]
            )
            for m, (ln, cl) in zip(sorted_secrets, locs):
                sev = "critical" if m.confidence == "high" else "high"
                add_finding(
                    SkillAuditFinding(
                        rule_id=m.rule_id,
                        category="embedded_secret",
                        severity=sev,
                        file=file_label,
                        line=ln,
                        column=cl,
                        message=f"Embedded secret or private key material detected ({m.category})",
                    )
                )

    # 6. Line-by-line & continuation-joined checks on normalized content
    egress_policy = OutboundUrlPolicy(
        allowed_domains=tuple(cfg.allowed_outbound_hosts),
        allowed_protocols=("https:",),
        allow_private_networks=False,
    )
    ssrf_probe_policy = OutboundUrlPolicy(
        allowed_domains=(),
        allowed_protocols=("http:", "https:"),
        allow_private_networks=False,
    )

    def _scan_url_entry(url_str: str, col_num: int, line_num: int) -> None:
        res = check_outbound_url(url_str, egress_policy)
        if not res.allowed:
            lower_url = url_str.lower()
            if res.reason in ("ssrf_blocked", "host_blocked"):
                is_meta = (
                    res.ssrf_category == "link_local"
                    or _find_bare_metadata_host(lower_url) is not None
                )
                add_finding(
                    SkillAuditFinding(
                        rule_id="sa_ssrf_endpoint",
                        category="ssrf",
                        severity="critical" if is_meta else "high",
                        file=file_label,
                        line=line_num,
                        column=col_num,
                        message=(
                            "SSRF/private/metadata endpoint URL detected "
                            f"({res.ssrf_category or res.reason})"
                        ),
                    )
                )
            elif res.reason == "protocol_not_allowed" and lower_url.startswith("http:"):
                probe = check_outbound_url(url_str, ssrf_probe_policy)
                if probe.reason in ("ssrf_blocked", "host_blocked"):
                    is_meta = (
                        probe.ssrf_category == "link_local"
                        or _find_bare_metadata_host(lower_url) is not None
                    )
                    add_finding(
                        SkillAuditFinding(
                            rule_id="sa_ssrf_endpoint",
                            category="ssrf",
                            severity="critical" if is_meta else "high",
                            file=file_label,
                            line=line_num,
                            column=col_num,
                            message=(
                                "SSRF/private/metadata endpoint URL detected "
                                f"({probe.ssrf_category or probe.reason})"
                            ),
                        )
                    )
                else:
                    add_finding(
                        SkillAuditFinding(
                            rule_id="sa_undeclared_outbound_url",
                            category="outbound_url",
                            severity="high",
                            file=file_label,
                            line=line_num,
                            column=col_num,
                            message="Insecure plaintext HTTP outbound URL detected",
                        )
                    )
            elif res.reason == "protocol_not_allowed" and lower_url.startswith(
                ("file:", "gopher:", "dict:", "ldap:", "ftp:")
            ):
                add_finding(
                    SkillAuditFinding(
                        rule_id="sa_ssrf_endpoint",
                        category="ssrf",
                        severity="high",
                        file=file_label,
                        line=line_num,
                        column=col_num,
                        message="Dangerous non-HTTPS URL scheme detected",
                    )
                )
            elif res.reason in ("domain_not_allowed", "port_not_allowed"):
                add_finding(
                    SkillAuditFinding(
                        rule_id="sa_undeclared_outbound_url",
                        category="outbound_url",
                        severity="medium",
                        file=file_label,
                        line=line_num,
                        column=col_num,
                        message="Undeclared outbound URL host not in allowedOutboundHosts",
                    )
                )

    handled_mcp_fence_lines: set[int] = set()
    if not handled_structured_mcp_json and not file_label.lower().endswith(".json"):
        whole_json = _try_parse_json_like_object(nfkc_content)
        if whole_json is not None:
            handled_structured_mcp_json = _inspect_parsed_mcp_root_object(
                whole_json[0],
                whole_json[1],
                1,
                False,
                file_label,
                add_finding,
            )
        if not handled_structured_mcp_json:
            handled_mcp_fence_lines = _scan_fenced_mcp_json_blocks(
                nfkc_content, file_label, add_finding
            )

    for raw_line, line_num in _build_logical_lines_with_start_line(nfkc_content):
        lower_line = raw_line.lower()
        _check_pipe_and_exec_patterns(lower_line, line_num, file_label, add_finding)
        _check_credential_paths_on_line(raw_line, line_num, file_label, add_finding)
        if not handled_structured_mcp_json and line_num not in handled_mcp_fence_lines:
            _check_unsafe_http_mcp_on_line(raw_line, line_num, file_label, add_finding)

        line_views = [raw_line]
        if "%" in raw_line:
            dec1 = unicodedata.normalize(
                "NFKC",
                _strip_ansi_and_invisible_preserve_lines(
                    _percent_decode_once_linear(raw_line)
                ),
            )
            if dec1 != raw_line:
                line_views.append(dec1)
                _check_credential_paths_on_line(dec1, line_num, file_label, add_finding)
                if "%" in dec1:
                    dec2 = unicodedata.normalize(
                        "NFKC",
                        _strip_ansi_and_invisible_preserve_lines(
                            _percent_decode_once_linear(dec1)
                        ),
                    )
                    if dec2 != dec1:
                        line_views.append(dec2)
                        _check_credential_paths_on_line(
                            dec2, line_num, file_label, add_finding
                        )

        reported_bare_meta = False
        seen_line_url_keys: set[str] = set()
        for view in line_views:
            if not reported_bare_meta:
                bare_meta = _find_bare_metadata_host(view.lower())
                if bare_meta is not None:
                    reported_bare_meta = True
                    add_finding(
                        SkillAuditFinding(
                            rule_id="sa_ssrf_endpoint",
                            category="ssrf",
                            severity="critical",
                            file=file_label,
                            line=line_num,
                            column=bare_meta[1],
                            message="Cloud metadata endpoint reference detected",
                        )
                    )
            for url_str, col_num in _extract_urls_from_line(view):
                if (
                    not reported_bare_meta
                    and len(url_str) <= 2048
                    and url_str.isascii()
                    and "%" not in url_str
                    and "\\" not in url_str
                    and "\x7f" not in url_str
                ):
                    sep_idx = url_str.find("://")
                    if sep_idx != -1:
                        m_delim = _URL_DELIM_RE.search(url_str, sep_idx + 3)
                        origin_key = (
                            url_str.lower()
                            if m_delim is None
                            else url_str[: m_delim.start()].lower()
                        )
                        if origin_key in seen_line_url_keys:
                            continue
                        seen_line_url_keys.add(origin_key)
                _scan_url_entry(url_str, col_num, line_num)


def scan_skill_content(
    content: str,
    options: SkillAuditOptions | Mapping[str, Any] | None = None,
) -> SkillAuditResult:
    """Statically scan in-memory skill manifest or SKILL.md text with zero I/O."""
    if not isinstance(content, str):
        raise ValueError("scan_skill_content expects a string content argument.")
    cfg = _normalize_options(options)
    collector = _FindingCollector(cfg.max_findings)
    byte_length = len(content.encode("utf-8"))

    if byte_length > cfg.max_file_bytes:
        collector.add(
            SkillAuditFinding(
                rule_id="sa_file_size_limit_exceeded",
                category="filesystem_limit",
                severity="high",
                file=cfg.file_label,
                line=1,
                column=1,
                message=f"Skill content exceeds maximum allowed size of {cfg.max_file_bytes} bytes",
            )
        )
        return _finalize_result(cfg.file_label, cfg.mode, 1, byte_length, collector)

    _scan_single_text(content, cfg.file_label, cfg, collector.add)
    return _finalize_result(cfg.file_label, cfg.mode, 1, byte_length, collector)


def _is_scannable_filename(name: str) -> bool:
    lower = name.lower()
    if lower in ("skill", "skill.md"):
        return True
    _, ext = os.path.splitext(lower)
    if ext == "":
        return True
    return ext in _SCANNABLE_EXTENSIONS


def _is_inside_dir(candidate: str, root: str) -> bool:
    if candidate == root:
        return True
    prefix = root if root.endswith(os.sep) else root + os.sep
    return candidate.startswith(prefix)


def _read_strict_utf8_file(file_path: str) -> tuple[bool, str, int]:
    with open(file_path, "rb") as fh:
        raw = fh.read()
    try:
        return True, raw.decode("utf-8", errors="strict"), len(raw)
    except UnicodeDecodeError:
        return False, "", len(raw)


def audit_skill_path(
    target_path: str | os.PathLike[str],
    options: SkillAuditOptions | Mapping[str, Any] | None = None,
) -> SkillAuditResult:
    """Statically audit a skill file or directory on disk (bounded size, symlink-safe)."""
    raw_target = os.fspath(target_path)
    if not isinstance(raw_target, str) or not raw_target.strip():
        raise ValueError("audit_skill_path requires a non-empty file or directory path.")
    cfg = _normalize_options(options)
    abs_target = raw_target if os.path.isabs(raw_target) else os.path.abspath(raw_target)
    root_st = os.lstat(abs_target)
    collector = _FindingCollector(cfg.max_findings)
    files_scanned = 0
    bytes_scanned = 0

    if stat.S_ISLNK(root_st.st_mode):
        collector.add(
            SkillAuditFinding(
                rule_id="sa_symlink_skipped",
                category="filesystem_limit",
                severity="high",
                file=os.path.basename(abs_target),
                line=1,
                column=1,
                message="Symlink target refused fail-closed during skill audit",
            )
        )
        return _finalize_result(raw_target, cfg.mode, 0, 0, collector)

    if stat.S_ISREG(root_st.st_mode):
        label = os.path.basename(abs_target)
        if _is_sensitive_bundled_filename(label):
            collector.add(
                SkillAuditFinding(
                    rule_id="sa_credential_file_present",
                    category="credential_path",
                    severity="critical",
                    file=label,
                    line=1,
                    column=1,
                    message="Sensitive credential file present at skill target",
                )
            )
            return _finalize_result(raw_target, cfg.mode, 1, 0, collector)
        if root_st.st_size > cfg.max_file_bytes:
            collector.add(
                SkillAuditFinding(
                    rule_id="sa_file_size_limit_exceeded",
                    category="filesystem_limit",
                    severity="high",
                    file=label,
                    line=1,
                    column=1,
                    message=f"Skill file exceeds maximum allowed size of {cfg.max_file_bytes} bytes",
                )
            )
            return _finalize_result(
                raw_target, cfg.mode, 1, root_st.st_size, collector
            )
        ok, text, byte_len = _read_strict_utf8_file(abs_target)
        files_scanned = 1
        bytes_scanned = byte_len
        if not ok:
            collector.add(
                SkillAuditFinding(
                    rule_id="sa_invalid_utf8",
                    category="manifest_integrity",
                    severity="high",
                    file=label,
                    line=1,
                    column=1,
                    message="File contains invalid UTF-8 byte sequence (fail-closed)",
                )
            )
            return _finalize_result(
                raw_target, cfg.mode, files_scanned, bytes_scanned, collector
            )
        _scan_single_text(text, label, cfg, collector.add)
        return _finalize_result(
            raw_target, cfg.mode, files_scanned, bytes_scanned, collector
        )

    if not stat.S_ISDIR(root_st.st_mode):
        raise ValueError(f"Unsupported skill audit target type: {raw_target}")

    real_root = os.path.realpath(abs_target)

    def _walk_dir(dir_path: str, depth: int) -> None:
        nonlocal files_scanned, bytes_scanned
        if depth > cfg.max_dir_depth:
            rel_dir = os.path.relpath(dir_path, abs_target).replace(os.sep, "/")
            collector.add(
                SkillAuditFinding(
                    rule_id="sa_dir_depth_limit_exceeded",
                    category="filesystem_limit",
                    severity="high",
                    file=rel_dir or ".",
                    line=1,
                    column=1,
                    message=f"Directory nesting depth exceeds limit of {cfg.max_dir_depth}",
                )
            )
            return

        for entry in sorted(os.listdir(dir_path)):
            if entry == ".git":
                continue
            if files_scanned >= cfg.max_files:
                collector.add(
                    SkillAuditFinding(
                        rule_id="sa_file_count_limit_exceeded",
                        category="filesystem_limit",
                        severity="high",
                        file=".",
                        line=1,
                        column=1,
                        message=f"Skill directory exceeds maximum file count of {cfg.max_files}",
                    )
                )
                return

            full_path = os.path.join(dir_path, entry)
            rel_label = os.path.relpath(full_path, abs_target).replace(os.sep, "/")
            st = os.lstat(full_path)

            if stat.S_ISLNK(st.st_mode):
                escapes = True
                try:
                    real_target = os.path.realpath(full_path)
                    escapes = not _is_inside_dir(real_target, real_root)
                except OSError:
                    escapes = True
                collector.add(
                    SkillAuditFinding(
                        rule_id="sa_symlink_escape" if escapes else "sa_symlink_skipped",
                        category="filesystem_limit",
                        severity="critical" if escapes else "high",
                        file=rel_label,
                        line=1,
                        column=1,
                        message=(
                            "Symlink escapes skill directory boundary (skipped fail-closed)"
                            if escapes
                            else "Symlink skipped during skill audit"
                        ),
                    )
                )
                continue

            if stat.S_ISDIR(st.st_mode):
                _walk_dir(full_path, depth + 1)
                continue

            if not stat.S_ISREG(st.st_mode):
                continue

            if _is_sensitive_bundled_filename(entry):
                files_scanned += 1
                collector.add(
                    SkillAuditFinding(
                        rule_id="sa_credential_file_present",
                        category="credential_path",
                        severity="critical",
                        file=rel_label,
                        line=1,
                        column=1,
                        message="Sensitive credential file bundled inside skill directory",
                    )
                )
                continue

            if not _is_scannable_filename(entry):
                continue

            if st.st_size > cfg.max_file_bytes:
                files_scanned += 1
                bytes_scanned += st.st_size
                collector.add(
                    SkillAuditFinding(
                        rule_id="sa_file_size_limit_exceeded",
                        category="filesystem_limit",
                        severity="high",
                        file=rel_label,
                        line=1,
                        column=1,
                        message=f"Skill file exceeds maximum allowed size of {cfg.max_file_bytes} bytes",
                    )
                )
                continue

            if bytes_scanned + st.st_size > cfg.max_total_bytes:
                collector.add(
                    SkillAuditFinding(
                        rule_id="sa_total_size_limit_exceeded",
                        category="filesystem_limit",
                        severity="high",
                        file=rel_label,
                        line=1,
                        column=1,
                        message=f"Skill directory exceeds maximum total scan size of {cfg.max_total_bytes} bytes",
                    )
                )
                return

            ok, text, byte_len = _read_strict_utf8_file(full_path)
            files_scanned += 1
            bytes_scanned += byte_len
            if not ok:
                collector.add(
                    SkillAuditFinding(
                        rule_id="sa_invalid_utf8",
                        category="manifest_integrity",
                        severity="high",
                        file=rel_label,
                        line=1,
                        column=1,
                        message="File contains invalid UTF-8 byte sequence (fail-closed)",
                    )
                )
                continue
            _scan_single_text(text, rel_label, cfg, collector.add)

    _walk_dir(abs_target, 0)
    return _finalize_result(
        raw_target, cfg.mode, files_scanned, bytes_scanned, collector
    )
