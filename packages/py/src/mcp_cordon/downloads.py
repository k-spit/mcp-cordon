"""Download content-type, extension, byte-size, and leading magic-byte inspection.

Provides spoof/mismatch detection and a strict `auto_execute: False` invariant.
Strictly zero runtime dependencies and zero filesystem/network I/O.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Literal, Mapping

DownloadVerdict = Literal["allow", "quarantine", "block"]

MagicFileType = Literal[
    "elf",
    "pe_mz",
    "macho_32",
    "macho_64",
    "macho_universal",
    "java_class",
    "shebang_script",
    "windows_lnk",
    "ole_compound",
    "wasm",
    "zip",
    "gzip",
    "tar",
    "rar",
    "seven_zip",
    "bzip2",
    "xz",
    "zstd",
    "pdf",
    "png",
    "jpeg",
    "gif",
    "webp",
]

DownloadReason = Literal[
    "executable_magic",
    "dangerous_extension",
    "dangerous_content_type",
    "content_mismatch",
    "max_bytes_exceeded",
    "invalid_size",
    "invalid_filename",
    "archive_content",
    "ole_compound_content",
    "content_type_not_allowed",
    "extension_not_allowed",
]

DEFAULT_MAX_DOWNLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB

_EXECUTABLE_MAGIC_TYPES: frozenset[str] = frozenset(
    {
        "elf",
        "pe_mz",
        "macho_32",
        "macho_64",
        "macho_universal",
        "java_class",
        "shebang_script",
        "windows_lnk",
        "wasm",
    }
)

_ARCHIVE_MAGIC_TYPES: frozenset[str] = frozenset(
    {"zip", "gzip", "tar", "rar", "seven_zip", "bzip2", "xz", "zstd"}
)

_DANGEROUS_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".dll",
        ".sys",
        ".scr",
        ".com",
        ".bat",
        ".cmd",
        ".ps1",
        ".psm1",
        ".psd1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".mjs",
        ".cjs",
        ".wsf",
        ".wsh",
        ".msi",
        ".msp",
        ".mst",
        ".lnk",
        ".hta",
        ".cpl",
        ".pif",
        ".inf",
        ".reg",
        ".sh",
        ".bash",
        ".zsh",
        ".csh",
        ".ksh",
        ".run",
        ".appimage",
        ".deb",
        ".rpm",
        ".dmg",
        ".pkg",
        ".app",
        ".command",
        ".jar",
        ".war",
        ".ear",
        ".class",
        ".wasm",
        ".so",
        ".dylib",
        ".elf",
        ".apk",
        ".ipa",
        ".py",
        ".pyc",
        ".rb",
        ".pl",
        ".php",
        ".docm",
        ".xlsm",
        ".pptm",
        ".dotm",
        ".xltm",
        ".potm",
        ".xlam",
        ".ppam",
    }
)

_ARCHIVE_EXTENSIONS: frozenset[str] = frozenset(
    {".zip", ".gz", ".gzip", ".tgz", ".tar", ".rar", ".7z", ".bz2", ".xz", ".zst"}
)

_ZIP_CONTAINER_DOCUMENT_EXTENSIONS: frozenset[str] = frozenset(
    {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub"}
)

_ZIP_CONTAINER_DOCUMENT_MIMES: frozenset[str] = frozenset(
    {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "application/vnd.oasis.opendocument.text",
        "application/vnd.oasis.opendocument.spreadsheet",
        "application/vnd.oasis.opendocument.presentation",
        "application/epub+zip",
    }
)

_DANGEROUS_CONTENT_TYPES: frozenset[str] = frozenset(
    {
        "application/x-msdownload",
        "application/x-msdos-program",
        "application/x-dosexec",
        "application/vnd.microsoft.portable-executable",
        "application/x-executable",
        "application/x-elf",
        "application/x-sharedlib",
        "application/x-mach-binary",
        "application/x-msi",
        "application/x-ms-shortcut",
        "application/x-sh",
        "application/x-shellscript",
        "text/x-shellscript",
        "text/x-sh",
        "application/x-bat",
        "application/x-csh",
        "application/java-archive",
        "application/java-vm",
        "application/x-java-class",
        "application/wasm",
        "application/javascript",
        "text/javascript",
        "application/x-javascript",
        "application/x-python-code",
        "text/x-python",
        "application/x-apple-diskimage",
        "application/vnd.android.package-archive",
        "application/hta",
        "application/vnd.ms-word.document.macroenabled.12",
        "application/vnd.ms-excel.sheet.macroenabled.12",
        "application/vnd.ms-powerpoint.presentation.macroenabled.12",
    }
)

_EXTENSION_EXPECTED_MAGIC: dict[str, MagicFileType] = {
    ".pdf": "pdf",
    ".png": "png",
    ".jpg": "jpeg",
    ".jpeg": "jpeg",
    ".gif": "gif",
    ".webp": "webp",
    ".docx": "zip",
    ".xlsx": "zip",
    ".pptx": "zip",
    ".odt": "zip",
    ".ods": "zip",
    ".odp": "zip",
    ".epub": "zip",
}

_MIME_EXPECTED_MAGIC: dict[str, MagicFileType] = {
    "application/pdf": "pdf",
    "image/png": "png",
    "image/jpeg": "jpeg",
    "image/gif": "gif",
    "image/webp": "webp",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "zip",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "zip",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": "zip",
    "application/vnd.oasis.opendocument.text": "zip",
    "application/vnd.oasis.opendocument.spreadsheet": "zip",
    "application/vnd.oasis.opendocument.presentation": "zip",
    "application/epub+zip": "zip",
}

_TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {".txt", ".json", ".csv", ".md", ".markdown", ".xml", ".yaml", ".yml", ".log"}
)

_TEXT_CONTENT_TYPES: frozenset[str] = frozenset(
    {
        "text/plain",
        "text/csv",
        "text/markdown",
        "application/json",
        "application/xml",
        "text/xml",
        "application/yaml",
        "text/yaml",
    }
)

_ARCHIVE_CONTENT_TYPES: frozenset[str] = frozenset(
    {
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/x-tar",
        "application/vnd.rar",
        "application/x-rar-compressed",
        "application/x-7z-compressed",
        "application/x-bzip2",
        "application/x-xz",
        "application/zstd",
    }
)

_URL_SCHEME_AUTHORITY_RE = re.compile(r"\A[a-zA-Z][a-zA-Z0-9+.-]*://")
_ENCODED_NULL_RE = re.compile(r"%00", re.IGNORECASE)


@dataclass(frozen=True)
class DownloadInspectionInput:
    url: str | None = None
    filename: str | None = None
    content_type: str | None = None
    byte_length: int | None = None
    data: bytes | bytearray | memoryview | None = None


@dataclass(frozen=True)
class DownloadPolicyOptions:
    max_bytes: int | float = DEFAULT_MAX_DOWNLOAD_BYTES
    allowed_content_types: tuple[str, ...] = ()
    allowed_extensions: tuple[str, ...] = ()
    archive_action: DownloadVerdict = "quarantine"
    ole_action: DownloadVerdict = "quarantine"


@dataclass(frozen=True)
class DownloadInspectionResult:
    verdict: DownloadVerdict
    auto_execute: Literal[False] = False
    reasons: tuple[DownloadReason, ...] = ()
    rule_ids: tuple[str, ...] = ()
    detected_type: MagicFileType | None = None
    normalized_content_type: str | None = None
    extension: str | None = None
    byte_length: int | None = None


def _coerce_download_input(
    item: DownloadInspectionInput | Mapping[str, Any],
) -> DownloadInspectionInput:
    if isinstance(item, DownloadInspectionInput):
        return item
    if not isinstance(item, Mapping):
        raise TypeError(
            "mcp-cordon: DownloadInspectionInput must be a dataclass or mapping."
        )
    return DownloadInspectionInput(
        url=item.get("url"),
        filename=item.get("filename"),
        content_type=item.get("content_type", item.get("contentType")),
        byte_length=item.get("byte_length", item.get("byteLength")),
        data=item.get("data", item.get("bytes")),
    )


def _coerce_download_policy(
    policy: DownloadPolicyOptions | Mapping[str, Any] | None,
) -> DownloadPolicyOptions:
    if policy is None:
        return DownloadPolicyOptions()
    if isinstance(policy, DownloadPolicyOptions):
        return policy
    if not isinstance(policy, Mapping):
        raise TypeError(
            "mcp-cordon: DownloadPolicyOptions must be a dataclass or mapping."
        )
    raw_max_bytes = policy.get(
        "max_bytes", policy.get("maxBytes", DEFAULT_MAX_DOWNLOAD_BYTES)
    )
    max_bytes: int | float
    if isinstance(raw_max_bytes, bool) or not isinstance(raw_max_bytes, (int, float)):
        max_bytes = -1
    else:
        max_bytes = raw_max_bytes
    raw_mimes = policy.get("allowed_content_types", policy.get("allowedContentTypes")) or ()
    raw_exts = policy.get("allowed_extensions", policy.get("allowedExtensions")) or ()
    archive_action = policy.get(
        "archive_action", policy.get("archiveAction", "quarantine")
    )
    ole_action = policy.get("ole_action", policy.get("oleAction", "quarantine"))
    return DownloadPolicyOptions(
        max_bytes=max_bytes,
        allowed_content_types=tuple(str(m) for m in raw_mimes),
        allowed_extensions=tuple(str(e) for e in raw_exts),
        archive_action=archive_action,
        ole_action=ole_action,
    )


def detect_magic_file_type(
    data: bytes | bytearray | memoryview,
) -> MagicFileType | None:
    """Sniff leading magic bytes for executables, scripts, archives, OLE2, and common documents/images."""
    raw = bytes(data[:264])
    if len(raw) < 2:
        return None

    if raw.startswith(b"\x7fELF"):
        return "elf"
    if raw.startswith(b"MZ"):
        return "pe_mz"
    if raw.startswith(b"#!"):
        return "shebang_script"
    if raw.startswith((b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe")):
        return "macho_32"
    if raw.startswith((b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")):
        return "macho_64"
    if raw.startswith((b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca", b"\xbe\xba\xfe\xca")):
        return "macho_universal"
    if raw.startswith(b"\xca\xfe\xba\xbe"):
        if len(raw) >= 8:
            next_word = int.from_bytes(raw[4:8], "big")
            major_version = int.from_bytes(raw[6:8], "big")
            if 1 <= next_word <= 32:
                return "macho_universal"
            if major_version >= 45:
                return "java_class"
        return "java_class"
    if raw.startswith(b"\x4c\x00\x00\x00\x01\x14\x02\x00"):
        return "windows_lnk"
    if raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole_compound"
    if raw.startswith(b"\x00asm"):
        return "wasm"
    if raw.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if raw.startswith(b"\x1f\x8b"):
        return "gzip"
    if raw.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
        return "rar"
    if raw.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "seven_zip"
    if raw.startswith(b"BZh"):
        return "bzip2"
    if raw.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if raw.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd"
    if len(raw) >= 262 and raw[257:262] == b"ustar":
        return "tar"
    if raw.startswith(b"%PDF-"):
        return "pdf"
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if raw.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "webp"

    return None


def _normalize_content_type(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    mime = raw.split(";", 1)[0].strip().lower()
    return mime or None


def _extract_extension_from_name(name: str) -> str | None:
    clean = name.strip()
    if "?" in clean:
        clean = clean.split("?", 1)[0]
    if "#" in clean:
        clean = clean.split("#", 1)[0]
    clean = clean.replace("\\", "/")
    if clean.endswith("/"):
        return None
    base = clean.rsplit("/", 1)[-1]
    trimmed = base.rstrip(". ")
    if not trimmed:
        return None
    last_dot = trimmed.rfind(".")
    if last_dot <= 0 or last_dot == len(trimmed) - 1:
        return None
    return trimmed[last_dot:].lower()


def _extract_extension_from_url(url: str) -> str | None:
    clean = url.strip()
    if "?" in clean:
        clean = clean.split("?", 1)[0]
    if "#" in clean:
        clean = clean.split("#", 1)[0]

    scheme_match = _URL_SCHEME_AUTHORITY_RE.match(clean)
    if scheme_match:
        after_slashes = clean[scheme_match.end() :]
        first_slash = after_slashes.find("/")
        if first_slash == -1:
            return None
        pathname = after_slashes[first_slash:]
        if not pathname or pathname.endswith("/"):
            return None
        return _extract_extension_from_name(pathname)

    return _extract_extension_from_name(clean)


def _has_null_byte(value: str | None) -> bool:
    return isinstance(value, str) and ("\x00" in value or _ENCODED_NULL_RE.search(value) is not None)


def _escalate_verdict(
    current: DownloadVerdict, nxt: DownloadVerdict
) -> DownloadVerdict:
    if current == "block" or nxt == "block":
        return "block"
    if current == "quarantine" or nxt == "quarantine":
        return "quarantine"
    return "allow"


def inspect_download(
    item: DownloadInspectionInput | Mapping[str, Any],
    policy: DownloadPolicyOptions | Mapping[str, Any] | None = None,
) -> DownloadInspectionResult:
    """Inspect a download for executable magic, dangerous types, size limits, and spoofing.

    Always returns `auto_execute=False`.
    """
    inp = _coerce_download_input(item)
    pol = _coerce_download_policy(policy)

    reasons: list[DownloadReason] = []
    rule_ids: list[str] = []
    verdict: DownloadVerdict = "allow"

    def add_finding(
        reason: DownloadReason, rule_id: str, severity: DownloadVerdict
    ) -> None:
        nonlocal verdict
        if reason not in reasons:
            reasons.append(reason)
        if rule_id not in rule_ids:
            rule_ids.append(rule_id)
        verdict = _escalate_verdict(verdict, severity)

    max_bytes_valid = (
        not isinstance(pol.max_bytes, bool)
        and isinstance(pol.max_bytes, (int, float))
        and math.isfinite(pol.max_bytes)
        and pol.max_bytes >= 0
    )
    if not max_bytes_valid:
        add_finding("invalid_size", "download_invalid_max_bytes", "block")

    if _has_null_byte(inp.filename) or _has_null_byte(inp.url):
        add_finding("invalid_filename", "download_null_byte_filename", "block")

    norm_ct = _normalize_content_type(inp.content_type)
    filename_ext = _extract_extension_from_name(inp.filename) if inp.filename else None
    url_ext = _extract_extension_from_url(inp.url) if inp.url else None
    extension = filename_ext or url_ext
    detected = detect_magic_file_type(inp.data) if inp.data is not None else None

    effective_size: int | None = (
        inp.byte_length
        if inp.byte_length is not None
        else (len(inp.data) if inp.data is not None else None)
    )

    if effective_size is not None:
        if (
            isinstance(effective_size, bool)
            or (isinstance(effective_size, float) and not math.isfinite(effective_size))
            or effective_size < 0
        ):
            add_finding("invalid_size", "download_invalid_size", "block")
        elif max_bytes_valid and effective_size > pol.max_bytes:
            add_finding(
                "max_bytes_exceeded",
                f"download_max_bytes_exceeded:{pol.max_bytes}",
                "block",
            )
    if max_bytes_valid and inp.data is not None and len(inp.data) > pol.max_bytes:
        add_finding(
            "max_bytes_exceeded",
            f"download_max_bytes_exceeded:{pol.max_bytes}",
            "block",
        )

    for candidate_ext in (filename_ext, url_ext):
        if candidate_ext and candidate_ext in _DANGEROUS_EXTENSIONS:
            add_finding(
                "dangerous_extension",
                f"download_dangerous_extension:{candidate_ext}",
                "block",
            )

    if norm_ct and norm_ct in _DANGEROUS_CONTENT_TYPES:
        add_finding(
            "dangerous_content_type",
            f"download_dangerous_content_type:{norm_ct}",
            "block",
        )

    if detected and detected in _EXECUTABLE_MAGIC_TYPES:
        add_finding(
            "executable_magic",
            f"download_executable_magic:{detected}",
            "block",
        )

    expected_from_ext = _EXTENSION_EXPECTED_MAGIC.get(extension) if extension else None
    expected_from_mime = _MIME_EXPECTED_MAGIC.get(norm_ct) if norm_ct else None
    is_zip_doc_ext = extension in _ZIP_CONTAINER_DOCUMENT_EXTENSIONS
    is_zip_doc_mime = norm_ct in _ZIP_CONTAINER_DOCUMENT_MIMES
    is_archive_ext = extension in _ARCHIVE_EXTENSIONS
    is_archive_mime = norm_ct in _ARCHIVE_CONTENT_TYPES

    if expected_from_ext and expected_from_mime and expected_from_ext != expected_from_mime:
        add_finding(
            "content_mismatch",
            f"download_mismatch:{expected_from_ext}_vs_{expected_from_mime}",
            "block",
        )

    if (is_archive_ext and is_zip_doc_mime) or (is_zip_doc_ext and is_archive_mime):
        add_finding(
            "content_mismatch",
            "download_archive_document_mismatch",
            "block",
        )

    expected = expected_from_ext or expected_from_mime
    has_non_empty_bytes = inp.data is not None and len(inp.data) > 0

    if expected and has_non_empty_bytes and detected != expected:
        add_finding(
            "content_mismatch",
            f"download_magic_mismatch:{expected}_got_{detected or 'unknown'}",
            "block",
        )
    elif (
        detected
        and (extension in _TEXT_EXTENSIONS or norm_ct in _TEXT_CONTENT_TYPES)
        and (
            detected in _EXECUTABLE_MAGIC_TYPES
            or detected in _ARCHIVE_MAGIC_TYPES
            or detected == "ole_compound"
        )
    ):
        add_finding(
            "content_mismatch",
            f"download_text_binary_mismatch:{detected}",
            "block",
        )

    is_archive = (
        (detected in _ARCHIVE_MAGIC_TYPES)
        or is_archive_ext
        or is_archive_mime
    )
    can_suppress_archive = (
        (is_zip_doc_ext or is_zip_doc_mime)
        and (detected is None or detected == "zip")
        and not is_archive_ext
        and not is_archive_mime
        and "content_mismatch" not in reasons
    )
    if is_archive and not can_suppress_archive:
        if pol.archive_action != "allow":
            add_finding(
                "archive_content",
                f"download_archive:{detected or extension or norm_ct or 'archive'}",
                pol.archive_action,
            )

    if (
        detected == "ole_compound"
        and "dangerous_extension" not in reasons
        and "content_mismatch" not in reasons
    ):
        if pol.ole_action != "allow":
            add_finding("ole_compound_content", "download_ole_compound", pol.ole_action)

    if pol.allowed_content_types:
        allowed_mimes = {
            m
            for m in (_normalize_content_type(x) for x in pol.allowed_content_types)
            if m
        }
        if not norm_ct or norm_ct not in allowed_mimes:
            add_finding(
                "content_type_not_allowed",
                f"download_content_type_not_allowed:{norm_ct or 'missing'}",
                "block",
            )

    if pol.allowed_extensions:
        allowed_exts = {
            (e.strip().lower() if e.strip().startswith(".") else f".{e.strip().lower()}")
            for e in pol.allowed_extensions
            if e.strip()
        }
        if not extension or extension not in allowed_exts:
            add_finding(
                "extension_not_allowed",
                f"download_extension_not_allowed:{extension or 'missing'}",
                "block",
            )

    return DownloadInspectionResult(
        verdict=verdict,
        auto_execute=False,
        reasons=tuple(reasons),
        rule_ids=tuple(rule_ids),
        detected_type=detected,
        normalized_content_type=norm_ct,
        extension=extension,
        byte_length=(
            effective_size
            if isinstance(effective_size, int) and not isinstance(effective_size, bool)
            else None
        ),
    )
