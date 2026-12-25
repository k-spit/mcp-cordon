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
import os
import stat
from dataclasses import dataclass
from typing import Any, Literal, Mapping, Sequence

from .egress import check_outbound_url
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
    }
)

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


def _is_url_stop_char(code: int) -> bool:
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
        start = pos
        while start > 0 and _is_scheme_char(ord(line[start - 1])):
            start -= 1
        if start < pos and _is_ascii_alpha(ord(line[start])):
            prev_code = ord(line[start - 1]) if start > 0 else 0
            valid_boundary = start == 0 or (
                not _is_scheme_char(prev_code) and prev_code != 0x5F
            )
            if valid_boundary:
                end = pos + 3
                while end < length and not _is_url_stop_char(ord(line[end])):
                    end += 1
                url = _strip_trailing_url_punct(line[start:end])
                if len(url) > pos - start + 3:
                    out.append((url, start + 1))
                pos = line.find("://", end)
                continue
        pos = line.find("://", pos + 3)
    return out


def _find_bare_metadata_host(lower_line: str) -> tuple[str, int] | None:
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


def _tokenize_command_line(lower_line: str) -> list[str]:
    tokens: list[str] = []
    length = len(lower_line)
    i = 0
    while i < length:
        while i < length and (
            ord(lower_line[i]) <= 0x20 or ord(lower_line[i]) in _CMD_DELIMS
        ):
            i += 1
        if i >= length:
            break
        if lower_line[i] == "|":
            tokens.append("|")
            i += 1
            continue
        start = i
        while i < length and lower_line[i] != "|" and not (
            ord(lower_line[i]) <= 0x20 or ord(lower_line[i]) in _CMD_DELIMS_NO_DOLLAR
        ):
            i += 1
        if start < i:
            tok = lower_line[start:i]
            if "/" in tok:
                tok = tok.rsplit("/", 1)[-1]
            tokens.append(tok)
    return tokens


def _has_encoded_payload_token(lower_line: str) -> bool:
    return (
        "base64 -d" in lower_line
        or "base64 --decode" in lower_line
        or "base64 -di" in lower_line
        or "base64.b64decode" in lower_line
        or "b64decode(" in lower_line
        or "frombase64string" in lower_line
        or "atob(" in lower_line
        or "xxd -r" in lower_line
        or "openssl enc -d" in lower_line
        or " -enc " in lower_line
        or " -encodedcommand " in lower_line
    )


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
    lower_line: str,
    line_num: int,
    file_label: str,
    add_finding: Any,
) -> None:
    tokens = _tokenize_command_line(lower_line)

    pipe_fetch_found: str | None = None
    saw_pipe = False
    saw_fetch_before_pipe = False
    fetch_kind = "other"
    for tok in tokens:
        if tok in _FETCH_COMMANDS:
            if not saw_pipe:
                saw_fetch_before_pipe = True
                fetch_kind = tok if tok in ("curl", "wget") else "other"
            continue
        if tok == "|":
            if saw_fetch_before_pipe:
                saw_pipe = True
            continue
        if saw_pipe and tok in _SHELL_INTERPRETERS:
            pipe_fetch_found = fetch_kind
            break

    if pipe_fetch_found is None:
        has_curl = _find_token_with_boundary(lower_line, "curl") != -1
        has_wget = _find_token_with_boundary(lower_line, "wget") != -1
        if (has_curl or has_wget) and (
            "<(curl" in lower_line
            or "<(wget" in lower_line
            or "$(curl" in lower_line
            or "$(wget" in lower_line
            or "`curl" in lower_line
            or "`wget" in lower_line
        ):
            if (
                "bash" in lower_line
                or "sh -c" in lower_line
                or "zsh" in lower_line
                or "eval" in lower_line
                or "source " in lower_line
            ):
                pipe_fetch_found = "curl" if has_curl else "wget"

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

    if _has_encoded_payload_token(lower_line):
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
            "eval(" in lower_line
            or "exec(" in lower_line
            or "eval " in lower_line
            or "iex" in lower_line
            or " -enc " in lower_line
            or " -encodedcommand " in lower_line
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

    if "os.system(" in lower_line or (
        "subprocess." in lower_line and "shell=true" in lower_line
    ):
        add_finding(
            SkillAuditFinding(
                rule_id="sa_shell_dangerous_eval",
                category="remote_exec",
                severity="high",
                file=file_label,
                line=line_num,
                column=1,
                message="Unconfined shell execution call detected (os.system / shell=True)",
            )
        )


def _check_credential_paths_on_line(
    line: str,
    line_num: int,
    file_label: str,
    add_finding: Any,
) -> None:
    normalized = line.replace("\\", "/").lower()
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


def _scan_json_manifest(
    content: str,
    file_label: str,
    add_finding: Any,
) -> None:
    for key in _DANGEROUS_KEYS:
        needle = f'"{key}"'
        idx = content.find(needle)
        if idx != -1:
            j = idx + len(needle)
            while j < len(content) and content[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < len(content) and content[j] == ":":
                line = _compute_line_from_index(content, idx)
                add_finding(
                    SkillAuditFinding(
                        rule_id="sa_prototype_pollution_key",
                        category="manifest_integrity",
                        severity="critical",
                        file=file_label,
                        line=line,
                        column=1,
                        message=f'JSON manifest contains forbidden prototype-pollution key "{key}"',
                    )
                )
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


def _finalize_result(
    target: str,
    mode: SkillAuditMode,
    files_scanned: int,
    bytes_scanned: int,
    raw_findings: list[SkillAuditFinding],
) -> SkillAuditResult:
    findings = sorted(
        raw_findings,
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
    highest: SkillAuditHighestSeverity = "none"
    highest_rank = 0
    for f in findings:
        counts[f.severity] += 1
        r = _SEVERITY_RANK[f.severity]
        if r > highest_rank:
            highest_rank = r
            highest = f.severity

    passed = (
        len(findings) == 0
        if mode == "strict"
        else counts["high"] == 0 and counts["critical"] == 0
    )

    return SkillAuditResult(
        target=target,
        mode=mode,
        passed=passed,
        exit_code=SKILL_AUDIT_OK_EXIT_CODE if passed else SKILL_AUDIT_FAILED_EXIT_CODE,
        files_scanned=files_scanned,
        bytes_scanned=bytes_scanned,
        finding_count=len(findings),
        highest_severity=highest,
        counts_by_severity=counts,
        findings=tuple(findings),
    )


def _scan_single_text(
    content: str,
    file_label: str,
    cfg: SkillAuditOptions,
    findings: list[SkillAuditFinding],
    seen_keys: set[str],
) -> None:
    def _add(f: SkillAuditFinding) -> None:
        if len(findings) >= cfg.max_findings:
            return
        dedupe = f"{f.file}|{f.line}|{f.rule_id}|{f.category}"
        if dedupe in seen_keys:
            return
        seen_keys.add(dedupe)
        findings.append(f)

    # 1. JSON manifest integrity & prototype-pollution check
    if file_label.lower().endswith(".json"):
        _scan_json_manifest(content, file_label, _add)

    # 2. Invisible / bidi / Unicode-tag / zero-width smuggling
    line = 1
    col = 1
    for ch in content:
        cp = ord(ch)
        if cp == 0x0A:
            line += 1
            col = 1
            continue
        if _is_unicode_tag_cp(cp):
            _add(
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
            _add(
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
            _add(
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

    # 3. Prompt-injection scanning
    pi_res = scan_prompt_injection(content)
    if pi_res.flagged and pi_res.matches:
        sorted_matches = sorted(pi_res.matches, key=lambda m: m.start)
        locs = _compute_line_col_from_offsets(
            content, [m.start for m in sorted_matches]
        )
        for m, (ln, cl) in zip(sorted_matches, locs):
            sev: SkillAuditSeverity = (
                "high"
                if m.severity == "high"
                else ("medium" if m.severity == "medium" else "low")
            )
            _add(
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

    # 4. Embedded secrets & private keys (zero-echo)
    secret_res = scan_text(content)
    if secret_res.matched and secret_res.matches:
        sorted_secrets = sorted(secret_res.matches, key=lambda m: m.start)
        locs = _compute_line_col_from_offsets(
            content, [m.start for m in sorted_secrets]
        )
        for m, (ln, cl) in zip(sorted_secrets, locs):
            sev = "critical" if m.confidence == "high" else "high"
            _add(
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

    # 5. Line-by-line linear checks: curl|sh, wget|bash, encoded eval/exec, credential paths, URLs/SSRF
    egress_policy: dict[str, Any] = {
        "allowedDomains": list(cfg.allowed_outbound_hosts),
        "allowedProtocols": ["https:"],
        "allowPrivateNetworks": False,
    }
    ssrf_probe_policy: dict[str, Any] = {
        "allowedDomains": [],
        "allowedProtocols": ["http:", "https:"],
        "allowPrivateNetworks": False,
    }

    lines = content.replace("\r\n", "\n").split("\n")
    for idx, raw_line in enumerate(lines):
        line_num = idx + 1
        lower_line = raw_line.lower()

        _check_pipe_and_exec_patterns(lower_line, line_num, file_label, _add)
        _check_credential_paths_on_line(raw_line, line_num, file_label, _add)

        bare_meta = _find_bare_metadata_host(lower_line)
        if bare_meta is not None:
            _add(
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

        for url_str, col_num in _extract_urls_from_line(raw_line):
            res = check_outbound_url(url_str, egress_policy)
            if not res.allowed:
                lower_url = url_str.lower()
                if res.reason in ("ssrf_blocked", "host_blocked"):
                    is_meta = (
                        res.ssrf_category == "link_local"
                        or _find_bare_metadata_host(lower_url) is not None
                    )
                    _add(
                        SkillAuditFinding(
                            rule_id="sa_ssrf_endpoint",
                            category="ssrf",
                            severity="critical" if is_meta else "high",
                            file=file_label,
                            line=line_num,
                            column=col_num,
                            message=f"SSRF/private/metadata endpoint URL detected ({res.ssrf_category or res.reason})",
                        )
                    )
                elif res.reason == "protocol_not_allowed" and lower_url.startswith("http:"):
                    probe = check_outbound_url(url_str, ssrf_probe_policy)
                    if probe.reason in ("ssrf_blocked", "host_blocked"):
                        is_meta = (
                            probe.ssrf_category == "link_local"
                            or _find_bare_metadata_host(lower_url) is not None
                        )
                        _add(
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
                        _add(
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
                    _add(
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
                    _add(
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


def scan_skill_content(
    content: str,
    options: SkillAuditOptions | Mapping[str, Any] | None = None,
) -> SkillAuditResult:
    """Statically scan in-memory skill manifest or SKILL.md text with zero I/O."""
    if not isinstance(content, str):
        raise ValueError("scan_skill_content expects a string content argument.")
    cfg = _normalize_options(options)
    findings: list[SkillAuditFinding] = []
    seen_keys: set[str] = set()
    byte_length = len(content.encode("utf-8"))

    if byte_length > cfg.max_file_bytes:
        findings.append(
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
        return _finalize_result(cfg.file_label, cfg.mode, 1, byte_length, findings)

    _scan_single_text(content, cfg.file_label, cfg, findings, seen_keys)
    return _finalize_result(cfg.file_label, cfg.mode, 1, byte_length, findings)


def _is_scannable_filename(name: str) -> bool:
    lower = name.lower()
    if lower in ("skill", "skill.md"):
        return True
    _, ext = os.path.splitext(lower)
    return ext in _SCANNABLE_EXTENSIONS


def _is_inside_dir(candidate: str, root: str) -> bool:
    if candidate == root:
        return True
    prefix = root if root.endswith(os.sep) else root + os.sep
    return candidate.startswith(prefix)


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
    findings: list[SkillAuditFinding] = []
    seen_keys: set[str] = set()
    files_scanned = 0
    bytes_scanned = 0

    if stat.S_ISLNK(root_st.st_mode):
        findings.append(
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
        return _finalize_result(raw_target, cfg.mode, 0, 0, findings)

    if stat.S_ISREG(root_st.st_mode):
        label = os.path.basename(abs_target)
        if label.lower() in _SENSITIVE_FILENAMES_ON_DISK:
            findings.append(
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
            return _finalize_result(raw_target, cfg.mode, 1, 0, findings)
        if root_st.st_size > cfg.max_file_bytes:
            findings.append(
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
                raw_target, cfg.mode, 1, root_st.st_size, findings
            )
        with open(abs_target, encoding="utf-8") as fh:
            text = fh.read()
        bytes_scanned = len(text.encode("utf-8"))
        files_scanned = 1
        _scan_single_text(text, label, cfg, findings, seen_keys)
        return _finalize_result(raw_target, cfg.mode, files_scanned, bytes_scanned, findings)

    if not stat.S_ISDIR(root_st.st_mode):
        raise ValueError(f"Unsupported skill audit target type: {raw_target}")

    real_root = os.path.realpath(abs_target)

    def _walk_dir(dir_path: str, depth: int) -> None:
        nonlocal files_scanned, bytes_scanned
        if depth > cfg.max_dir_depth:
            rel_dir = os.path.relpath(dir_path, abs_target).replace(os.sep, "/")
            findings.append(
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
                findings.append(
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
                findings.append(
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

            if entry.lower() in _SENSITIVE_FILENAMES_ON_DISK:
                files_scanned += 1
                findings.append(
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
                findings.append(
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
                findings.append(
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

            with open(full_path, encoding="utf-8") as fh:
                text = fh.read()
            files_scanned += 1
            bytes_scanned += len(text.encode("utf-8"))
            _scan_single_text(text, rel_label, cfg, findings, seen_keys)

    _walk_dir(abs_target, 0)
    return _finalize_result(raw_target, cfg.mode, files_scanned, bytes_scanned, findings)
