"""Download content-type, extension, byte-size, leading magic-byte inspection,
filename/Content-Disposition sanitization, symlink-safe target confinement,
and streaming cumulative byte-limit enforcement.

Provides spoof/mismatch detection and a strict `auto_execute: False` invariant.
Strictly zero runtime dependencies (Python stdlib only).
Core `inspect_download` and `detect_magic_file_type` remain strictly zero-I/O.
"""

from __future__ import annotations

import errno
import math
import os
import re
import stat
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, Literal, Mapping

from .paths import SymlinkLoopError, check_path, resolve_path_symlink_safe
from .recovery import resolve_recovery_hint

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
    "archive_bomb",
    "zip_slip",
    "ole_compound_content",
    "content_type_not_allowed",
    "extension_not_allowed",
]

DEFAULT_MAX_DOWNLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB
DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MiB
DEFAULT_MAX_ARCHIVE_COMPRESSION_RATIO = 100
DEFAULT_MAX_ARCHIVE_ENTRIES = 10_000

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
_ENCODED_NULL_RE = re.compile(r"%(?:25)*00", re.IGNORECASE)
_CONTROL_OR_CRLF_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u010d\u010a]")
_WINDOWS_RESERVED_NAME_RE = re.compile(
    r"\A(?:con|prn|aux|nul|com[0-9]|lpt[0-9]|conin\$|conout\$)\Z", re.IGNORECASE
)
_WINDOWS_SHORT_83_RE = re.compile(
    r"\A[A-Za-z0-9!#$%&'()\-@^_{}]{1,6}~[1-9](?:\.[^.]*)?\Z"
)
_MALFORMED_PERCENT_RE = re.compile(r"%(?![0-9a-fA-F]{2})")
_IIS_UNICODE_ESCAPE_RE = re.compile(r"%(?:25)*u[0-9a-fA-F]{4}", re.IGNORECASE)
_PERCENT_RUN_RE = re.compile(r"(?:%[0-9a-fA-F]{2})+")
_ENCODED_DOT_OR_SEP_RE = re.compile(
    r"%(?:25)*(?:2e|2f|5c|0[0-9a-fA-F]|1[0-9a-fA-F]|7f)", re.IGNORECASE
)
_PERCENT_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")
_TRAVERSAL_SEG_RE = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")
_URL_TRAVERSAL_SEG_RE = re.compile(r"(?:^|/)\.\.(?:/|$)")
_UNICODE_DANGEROUS_NORMALIZED_RE = re.compile(r"[/\\.:<>\x00-\x1f\x7f]")
_UNICODE_EXTRA_LOOKALIKE_RE = re.compile(r"[\u3002\uff61\u2215\u2216\u29f5]")
_ILLEGAL_FILENAME_CHARS_RE = re.compile(r'["<>|?*;]')
_ZIP_DRIVE_LETTER_RE = re.compile(r"\A[a-zA-Z]:")
_ZIP_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _has_bidi_or_invisible_char(value: str) -> bool:
    for ch in value:
        cp = ord(ch)
        if (
            cp in (0x061C, 0x200E, 0x200F, 0x00AD, 0x034F, 0x180E, 0xFEFF)
            or (0x202A <= cp <= 0x202E)
            or (0x2066 <= cp <= 0x2069)
            or (0x200B <= cp <= 0x200D)
            or (0x2060 <= cp <= 0x2064)
            or (0xE0000 <= cp <= 0xE007F)
        ):
            return True
    return False


def _parse_zip64_sizes(
    raw: bytes,
    extra_offset: int,
    extra_len: int,
    raw_uncompressed: int,
    raw_compressed: int,
) -> tuple[int, int, bool]:
    pos = extra_offset
    end = min(len(raw), extra_offset + extra_len)
    while pos + 4 <= end:
        header_id = int.from_bytes(raw[pos : pos + 2], "little")
        data_size = int.from_bytes(raw[pos + 2 : pos + 4], "little")
        pos += 4
        if pos + data_size > end:
            break
        if header_id == 0x0001:
            cur = pos
            uncompressed = raw_uncompressed
            compressed = raw_compressed
            if raw_uncompressed == 0xFFFFFFFF:
                if cur + 8 > pos + data_size:
                    return (0, 0, False)
                uncompressed = int.from_bytes(raw[cur : cur + 8], "little")
                cur += 8
            if raw_compressed == 0xFFFFFFFF:
                if cur + 8 > pos + data_size:
                    return (0, 0, False)
                compressed = int.from_bytes(raw[cur : cur + 8], "little")
            return (uncompressed, compressed, True)
        pos += data_size
    return (raw_uncompressed, raw_compressed, False)


def _is_zip_slip_entry_name(name_bytes: bytes, utf8_flag: bool) -> bool:
    try:
        name = name_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        if utf8_flag:
            return True
        name = name_bytes.decode("latin-1")

    if (
        len(name) == 0
        or "\x00" in name
        or _ZIP_CONTROL_CHAR_RE.search(name) is not None
        or _has_bidi_or_invisible_char(name)
        or name.startswith("/")
        or name.startswith("\\")
        or _ZIP_DRIVE_LETTER_RE.match(name) is not None
    ):
        return True
    normalized = name.replace("\\", "/")
    for seg in normalized.split("/"):
        if seg == "..":
            return True
    return False


def _inspect_zip_archive_headers(
    data: bytes | bytearray | memoryview,
    max_uncompressed_bytes: int | float,
    max_compression_ratio: int | float,
    max_entries: int | float,
) -> list[tuple[Literal["archive_bomb", "zip_slip"], str]]:
    """Strictly linear-time O(N), zero-decompression ZIP header inspector.

    Detects zip bombs (uncompressed size, ratio, entry count, ZIP64 sentinels),
    zip-slip paths, POSIX symlink entries (S_IFLNK), fake-empty EOCDs, and
    LFH/CD header desynchronization without ever decompressing archive payloads.
    """
    raw = bytes(data)
    findings: list[tuple[Literal["archive_bomb", "zip_slip"], str]] = []
    seen_rules: set[str] = set()

    def push(reason: Literal["archive_bomb", "zip_slip"], rule_id: str) -> None:
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            findings.append((reason, rule_id))

    if len(raw) < 30:
        return findings

    max_uncomp = max(0, int(max_uncompressed_bytes))
    max_ratio = max(1, int(max_compression_ratio))
    max_entries_safe = max(0, int(max_entries))

    def check_sizes(
        method: int,
        flags: int,
        raw_uncompressed: int,
        raw_compressed: int,
        extra_offset: int,
        extra_len: int,
        total_ref: list[int],
    ) -> None:
        uncompressed = raw_uncompressed
        compressed = raw_compressed
        if raw_uncompressed == 0xFFFFFFFF or raw_compressed == 0xFFFFFFFF:
            z_uncomp, z_comp, found = _parse_zip64_sizes(
                raw, extra_offset, extra_len, raw_uncompressed, raw_compressed
            )
            if not found:
                push("archive_bomb", "download_archive_bomb_zip64_overflow")
                return
            uncompressed = z_uncomp
            compressed = z_comp

        total_ref[0] += uncompressed
        if uncompressed > max_uncomp or total_ref[0] > max_uncomp:
            push("archive_bomb", "download_archive_bomb_uncompressed_size")

        uses_data_descriptor = (flags & 0x08) != 0
        if not uses_data_descriptor or uncompressed > 0 or compressed > 0:
            if method != 0 and compressed == 0 and uncompressed > 0:
                push("archive_bomb", "download_archive_bomb_ratio")
            elif (
                uncompressed > 1024
                and compressed > 0
                and uncompressed > compressed * max_ratio
            ):
                push("archive_bomb", "download_archive_bomb_ratio")

    # 1. Search backward (bounded to max 65557 bytes) for EOCD signature PK\x05\x06.
    min_eocd_pos = max(0, len(raw) - 65557)
    eocd_pos = -1
    for i in range(len(raw) - 22, min_eocd_pos - 1, -1):
        if raw[i : i + 4] == b"PK\x05\x06":
            comment_len = int.from_bytes(raw[i + 20 : i + 22], "little")
            if i + 22 + comment_len == len(raw):
                eocd_pos = i
                break

    cd_total_ref = [0]
    eocd_total_entries = 0
    cd_size = 0
    cd_entry_count = 0

    if eocd_pos != -1:
        eocd_total_entries = int.from_bytes(raw[eocd_pos + 10 : eocd_pos + 12], "little")
        cd_size = int.from_bytes(raw[eocd_pos + 12 : eocd_pos + 16], "little")
        cd_offset = int.from_bytes(raw[eocd_pos + 16 : eocd_pos + 20], "little")

        if eocd_total_entries > max_entries_safe and eocd_total_entries != 0xFFFF:
            push("archive_bomb", "download_archive_bomb_entry_count")

        if cd_offset <= len(raw) and cd_size <= len(raw) - cd_offset:
            cd_end = cd_offset + cd_size
            pos = cd_offset
            while pos + 46 <= cd_end:
                if raw[pos : pos + 4] != b"PK\x01\x02":
                    break
                cd_entry_count += 1
                if cd_entry_count > max_entries_safe:
                    push("archive_bomb", "download_archive_bomb_entry_count")
                    break

                # F1: Detect POSIX symlink entries via external_file_attributes (S_IFLNK = 0o120000).
                _version_made_by = int.from_bytes(raw[pos + 4 : pos + 6], "little")
                external_attr = int.from_bytes(raw[pos + 38 : pos + 42], "little")
                unix_mode = (external_attr >> 16) & 0o170000
                if unix_mode == 0o120000:
                    push("zip_slip", "download_zip_slip_symlink")

                flags = int.from_bytes(raw[pos + 8 : pos + 10], "little")
                method = int.from_bytes(raw[pos + 10 : pos + 12], "little")
                raw_compressed = int.from_bytes(raw[pos + 20 : pos + 24], "little")
                raw_uncompressed = int.from_bytes(raw[pos + 24 : pos + 28], "little")
                name_len = int.from_bytes(raw[pos + 28 : pos + 30], "little")
                extra_len = int.from_bytes(raw[pos + 30 : pos + 32], "little")
                comment_len = int.from_bytes(raw[pos + 32 : pos + 34], "little")
                local_header_offset = int.from_bytes(raw[pos + 42 : pos + 46], "little")
                next_pos = pos + 46 + name_len + extra_len + comment_len
                if next_pos > cd_end or next_pos <= pos:
                    break

                name_bytes = raw[pos + 46 : pos + 46 + name_len]
                if _is_zip_slip_entry_name(name_bytes, (flags & 0x0800) != 0):
                    push("zip_slip", "download_zip_slip_entry")

                check_sizes(
                    method,
                    flags,
                    raw_uncompressed,
                    raw_compressed,
                    pos + 46 + name_len,
                    extra_len,
                    cd_total_ref,
                )

                # F2: Cross-verify CD entry against its referenced Local File Header (LFH).
                if local_header_offset != 0xFFFFFFFF:
                    if (
                        local_header_offset + 30 > len(raw)
                        or raw[local_header_offset : local_header_offset + 4] != b"PK\x03\x04"
                    ):
                        push("zip_slip", "download_zip_slip_header_mismatch")
                    else:
                        lfh_flags = int.from_bytes(
                            raw[local_header_offset + 6 : local_header_offset + 8], "little"
                        )
                        lfh_raw_comp = int.from_bytes(
                            raw[local_header_offset + 18 : local_header_offset + 22], "little"
                        )
                        lfh_raw_uncomp = int.from_bytes(
                            raw[local_header_offset + 22 : local_header_offset + 26], "little"
                        )
                        lfh_name_len = int.from_bytes(
                            raw[local_header_offset + 26 : local_header_offset + 28], "little"
                        )
                        if local_header_offset + 30 + lfh_name_len > len(raw):
                            push("zip_slip", "download_zip_slip_header_mismatch")
                        else:
                            lfh_name_bytes = raw[
                                local_header_offset + 30 : local_header_offset + 30 + lfh_name_len
                            ]
                            if lfh_name_bytes != name_bytes:
                                push("zip_slip", "download_zip_slip_header_mismatch")
                        lfh_uses_dd = (lfh_flags & 0x08) != 0
                        sizes_comparable = (
                            lfh_raw_comp != 0xFFFFFFFF
                            and lfh_raw_uncomp != 0xFFFFFFFF
                            and raw_compressed != 0xFFFFFFFF
                            and raw_uncompressed != 0xFFFFFFFF
                        )
                        if (
                            sizes_comparable
                            and (not lfh_uses_dd or lfh_raw_comp != 0 or lfh_raw_uncomp != 0)
                            and (
                                lfh_raw_comp != raw_compressed
                                or lfh_raw_uncomp != raw_uncompressed
                            )
                        ):
                            push("archive_bomb", "download_archive_bomb_header_mismatch")

                pos = next_pos

    # 2. Always perform linear O(N) Local File Header (PK\x03\x04) walk with an independent counter.
    lfh_total_ref = [0]
    offset = 0
    lfh_count = 0
    while offset + 30 <= len(raw):
        if raw[offset : offset + 4] != b"PK\x03\x04":
            break
        lfh_count += 1
        if lfh_count > max_entries_safe:
            push("archive_bomb", "download_archive_bomb_entry_count")
            break
        flags = int.from_bytes(raw[offset + 6 : offset + 8], "little")
        method = int.from_bytes(raw[offset + 8 : offset + 10], "little")
        raw_compressed = int.from_bytes(raw[offset + 18 : offset + 22], "little")
        raw_uncompressed = int.from_bytes(raw[offset + 22 : offset + 26], "little")
        name_len = int.from_bytes(raw[offset + 26 : offset + 28], "little")
        extra_len = int.from_bytes(raw[offset + 28 : offset + 30], "little")
        data_start = offset + 30 + name_len + extra_len
        if data_start > len(raw):
            check_sizes(
                method,
                flags,
                raw_uncompressed,
                raw_compressed,
                offset + 30 + name_len,
                max(0, min(extra_len, len(raw) - (offset + 30 + name_len))),
                lfh_total_ref,
            )
            break

        name_bytes = raw[offset + 30 : offset + 30 + name_len]
        if _is_zip_slip_entry_name(name_bytes, (flags & 0x0800) != 0):
            push("zip_slip", "download_zip_slip_entry")

        check_sizes(
            method,
            flags,
            raw_uncompressed,
            raw_compressed,
            offset + 30 + name_len,
            extra_len,
            lfh_total_ref,
        )

        if (flags & 0x08) != 0 or raw_compressed == 0xFFFFFFFF:
            break
        next_offset = data_start + raw_compressed
        if next_offset <= offset or next_offset > len(raw):
            break
        offset = next_offset

    # F2: Reject fake-empty EOCD or hidden LFH entries omitted from the Central Directory.
    if eocd_pos != -1 and lfh_count > 0:
        if (
            cd_entry_count == 0
            or cd_size == 0
            or (eocd_total_entries != 0xFFFF and lfh_count > cd_entry_count)
        ):
            push("archive_bomb", "download_archive_bomb_header_mismatch")

    return findings


@dataclass(frozen=True)
class DownloadInspectionInput:
    url: str | None = None
    filename: str | None = None
    content_disposition: str | None = None
    content_type: str | None = None
    byte_length: int | None = None
    data: bytes | bytearray | memoryview | None = None


@dataclass(frozen=True)
class SanitizedDownloadTarget:
    allowed: bool
    safe_filename: str | None = None
    resolved_path: str | None = None
    reason: str | None = None
    rule_id: str | None = None
    recovery_hint: str | None = None


@dataclass(frozen=True)
class SafeDownloadWriteResult:
    allowed: bool
    written: bool
    auto_execute: Literal[False] = False
    safe_filename: str | None = None
    resolved_path: str | None = None
    inspection: DownloadInspectionResult | None = None
    reason: str | None = None
    rule_id: str | None = None
    recovery_hint: str | None = None


class DownloadSizeLimitError(ValueError):
    """Raised when cumulative received download bytes exceed the configured max_bytes cap."""

    def __init__(
        self, max_bytes: int, bytes_received: int, message: str | None = None
    ) -> None:
        super().__init__(
            message
            or f"Download size limit exceeded: received {bytes_received} bytes (max {max_bytes})"
        )
        self.max_bytes = max_bytes
        self.bytes_received = bytes_received
        self.recovery_hint: str = resolve_recovery_hint(
            category="download",
            reason="max_bytes_exceeded",
            rule_id="download_max_bytes_exceeded",
        )
        self.code = "MCP_CORDON_DOWNLOAD_SIZE_EXCEEDED"


class DownloadSizeLimiter:
    """Enforces a strict cumulative received-byte cap independent of spoofed Content-Length."""

    def __init__(self, max_bytes: int) -> None:
        if (
            isinstance(max_bytes, bool)
            or not isinstance(max_bytes, (int, float))
            or not math.isfinite(max_bytes)
            or max_bytes < 0
        ):
            raise DownloadSizeLimitError(
                0, 0, f"mcp-cordon: invalid max_bytes limit ({max_bytes!r})"
            )
        self._max_bytes: int = int(max_bytes)
        self._bytes_received: int = 0
        self._exceeded: bool = False

    @property
    def max_bytes(self) -> int:
        return self._max_bytes

    @property
    def bytes_received(self) -> int:
        return self._bytes_received

    @property
    def exceeded(self) -> bool:
        return self._exceeded

    def feed(self, chunk: bytes | bytearray | memoryview | str | int) -> int:
        if isinstance(chunk, bool):
            raise TypeError("mcp-cordon: chunk cannot be a bool.")
        if isinstance(chunk, int):
            if chunk < 0:
                raise ValueError("mcp-cordon: chunk length must be non-negative.")
            chunk_len = chunk
        elif isinstance(chunk, str):
            chunk_len = len(chunk.encode("utf-8"))
        else:
            chunk_len = len(chunk)

        self._bytes_received += chunk_len
        if self._bytes_received > self._max_bytes:
            self._exceeded = True
            raise DownloadSizeLimitError(self._max_bytes, self._bytes_received)
        return self._bytes_received

    def iter_chunks(
        self, chunks: Iterable[bytes | bytearray | memoryview]
    ) -> Iterator[bytes]:
        for chunk in chunks:
            raw = bytes(chunk)
            self.feed(raw)
            yield raw

    def read_stream(self, stream: Any, chunk_size: int = 65536) -> bytes:
        if chunk_size <= 0:
            raise ValueError("mcp-cordon: chunk_size must be positive.")
        buf = bytearray()
        while True:
            chunk = stream.read(chunk_size)
            if not chunk:
                break
            if isinstance(chunk, str):
                raw = chunk.encode("utf-8")
            else:
                raw = bytes(chunk)
            self.feed(raw)
            buf.extend(raw)
        return bytes(buf)


@dataclass(frozen=True)
class DownloadPolicyOptions:
    max_bytes: int | float = DEFAULT_MAX_DOWNLOAD_BYTES
    allowed_content_types: tuple[str, ...] = ()
    allowed_extensions: tuple[str, ...] = ()
    archive_action: DownloadVerdict = "quarantine"
    ole_action: DownloadVerdict = "quarantine"
    max_archive_uncompressed_bytes: int | float = DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES
    max_archive_compression_ratio: int | float = DEFAULT_MAX_ARCHIVE_COMPRESSION_RATIO
    max_archive_entries: int | float = DEFAULT_MAX_ARCHIVE_ENTRIES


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
    recovery_hint: str | None = None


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
        content_disposition=item.get(
            "content_disposition", item.get("contentDisposition")
        ),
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
    max_archive_uncompressed_bytes = policy.get(
        "max_archive_uncompressed_bytes",
        policy.get("maxArchiveUncompressedBytes", DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES),
    )
    max_archive_compression_ratio = policy.get(
        "max_archive_compression_ratio",
        policy.get("maxArchiveCompressionRatio", DEFAULT_MAX_ARCHIVE_COMPRESSION_RATIO),
    )
    max_archive_entries = policy.get(
        "max_archive_entries",
        policy.get("maxArchiveEntries", DEFAULT_MAX_ARCHIVE_ENTRIES),
    )
    return DownloadPolicyOptions(
        max_bytes=max_bytes,
        allowed_content_types=tuple(str(m) for m in raw_mimes),
        allowed_extensions=tuple(str(e) for e in raw_exts),
        archive_action=archive_action,
        ole_action=ole_action,
        max_archive_uncompressed_bytes=max_archive_uncompressed_bytes,
        max_archive_compression_ratio=max_archive_compression_ratio,
        max_archive_entries=max_archive_entries,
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
    return isinstance(value, str) and (
        "\x00" in value or _ENCODED_NULL_RE.search(value) is not None
    )


def _decode_percent_runs_strict_utf8(text: str) -> str | None:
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

    decoded = _PERCENT_RUN_RE.sub(_repl, text)
    return None if failed else decoded


def _has_unicode_filename_spoof(value: str) -> bool:
    if _UNICODE_EXTRA_LOOKALIKE_RE.search(value) is not None:
        return True
    for ch in value:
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


def _has_percent_encoded_extension(basename: str) -> bool:
    last_dot = basename.rfind(".")
    if last_dot <= 0 or last_dot == len(basename) - 1:
        return False
    return _PERCENT_HEX_RE.search(basename[last_dot + 1 :]) is not None


def _inspect_filename_candidate(raw_name: str) -> tuple[list[str], list[str]]:
    invalid_rule_ids: list[str] = []
    extensions: list[str] = []

    def push_rule(rule_id: str) -> None:
        if rule_id not in invalid_rule_ids:
            invalid_rule_ids.append(rule_id)

    def push_ext(ext: str | None) -> None:
        if ext and ext not in extensions:
            extensions.append(ext)

    if not isinstance(raw_name, str) or len(raw_name) == 0:
        push_rule("download_invalid_filename")
        return invalid_rule_ids, extensions

    if _has_null_byte(raw_name):
        push_rule("download_null_byte_filename")

    if _CONTROL_OR_CRLF_RE.search(raw_name) is not None:
        push_rule("download_control_char_filename")

    if _has_bidi_or_invisible_char(raw_name):
        push_rule("download_bidi_or_invisible_filename")

    if (
        raw_name in (".", "..")
        or "/" in raw_name
        or "\\" in raw_name
        or _TRAVERSAL_SEG_RE.search(raw_name) is not None
    ):
        push_rule("download_path_traversal_filename")

    if ":" in raw_name or _ILLEGAL_FILENAME_CHARS_RE.search(raw_name) is not None:
        push_rule("download_invalid_filename")

    def check_windows_names(candidate: str) -> None:
        trimmed = candidate.strip().rstrip(". ")
        if not trimmed:
            return
        stem = trimmed.split(".", 1)[0]
        if _WINDOWS_RESERVED_NAME_RE.match(stem) is not None:
            push_rule("download_windows_reserved_filename")
        if _WINDOWS_SHORT_83_RE.match(trimmed) is not None:
            push_rule("download_windows_short_filename")

    check_windows_names(raw_name)
    nfkc_raw = unicodedata.normalize("NFKC", raw_name)
    if nfkc_raw != raw_name:
        check_windows_names(nfkc_raw)
    push_ext(_extract_extension_from_name(raw_name))

    # Catch trailing-quote extension smuggling on raw filenames (e.g. `payload.exe'`),
    # while preserving benign interior apostrophes like `O'Brien_Report.pdf`.
    trimmed_right = raw_name.rstrip(" ")
    if trimmed_right.endswith("'") or trimmed_right.endswith('"'):
        quote_stripped_ext = _extract_extension_from_name(trimmed_right.rstrip("'\". "))
        if quote_stripped_ext and quote_stripped_ext in _DANGEROUS_EXTENSIONS:
            push_rule("download_invalid_filename")
            push_ext(quote_stripped_ext)

    if _has_unicode_filename_spoof(raw_name):
        push_rule("download_unicode_spoof_filename")
        push_ext(_extract_extension_from_name(nfkc_raw))

    if "%" in raw_name:
        if (
            _MALFORMED_PERCENT_RE.search(raw_name) is not None
            or _IIS_UNICODE_ESCAPE_RE.search(raw_name) is not None
            or _ENCODED_DOT_OR_SEP_RE.search(raw_name) is not None
        ):
            push_rule("download_encoded_filename")
        if _has_percent_encoded_extension(raw_name):
            push_rule("download_encoded_extension")

        current = raw_name
        for _ in range(5):
            decoded = _decode_percent_runs_strict_utf8(current)
            if decoded is None:
                push_rule("download_encoded_filename")
                break
            if decoded == current:
                break
            current = decoded
            if (
                _CONTROL_OR_CRLF_RE.search(current) is not None
                or "/" in current
                or "\\" in current
                or current == ".."
                or _TRAVERSAL_SEG_RE.search(current) is not None
                or ":" in current
                or _ILLEGAL_FILENAME_CHARS_RE.search(current) is not None
            ):
                push_rule("download_encoded_filename")
            if _has_bidi_or_invisible_char(current):
                push_rule("download_bidi_or_invisible_filename")
            nfkc_current = unicodedata.normalize("NFKC", current)
            if _has_bidi_or_invisible_char(current):
                push_rule("download_bidi_or_invisible_filename")
            if _has_unicode_filename_spoof(current):
                push_rule("download_unicode_spoof_filename")
                push_ext(_extract_extension_from_name(nfkc_current))
            check_windows_names(current)
            if nfkc_current != current:
                check_windows_names(nfkc_current)
            push_ext(_extract_extension_from_name(current))

    return invalid_rule_ids, extensions


def _split_content_disposition_params(header: str) -> tuple[list[str], bool]:
    parts: list[str] = []
    current: list[str] = []
    quote_char: str | None = None
    escaped = False
    expecting_value = False

    for ch in header:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if quote_char is not None:
            if ch == "\\" and quote_char == '"':
                escaped = True
                current.append(ch)
                continue
            if ch == quote_char:
                quote_char = None
            current.append(ch)
            continue
        if ch == "=":
            expecting_value = True
            current.append(ch)
            continue
        if expecting_value:
            if ch in (" ", "\t"):
                current.append(ch)
                continue
            expecting_value = False
            if ch in ('"', "'"):
                quote_char = ch
                current.append(ch)
                continue
        elif ch == '"':
            quote_char = '"'
            current.append(ch)
            continue
        if ch == ";":
            parts.append("".join(current))
            current = []
            expecting_value = False
            continue
        current.append(ch)
    if current:
        parts.append("".join(current))
    return parts, (quote_char is not None or escaped)


_RFC2231_CONT_KEY_RE = re.compile(r"\Afilename\*(\d+)(\*)?\Z")
_MAX_RFC2231_SECTIONS = 64


def _is_closing_quote_escaped(val: str) -> bool:
    backslashes = 0
    idx = len(val) - 2
    while idx >= 0 and val[idx] == "\\":
        backslashes += 1
        idx -= 1
    return (backslashes % 2) == 1


def _unquote_disposition_value(val: str, push_rule: Any = None) -> str:
    if val.startswith('"'):
        if len(val) < 2 or not val.endswith('"') or _is_closing_quote_escaped(val):
            if push_rule is not None:
                push_rule("download_invalid_content_disposition")
            return re.sub(r"\\(.)", r"\1", val[1:])
        return re.sub(r"\\(.)", r"\1", val[1:-1])
    if val.startswith("'"):
        if len(val) < 2 or not val.endswith("'"):
            if push_rule is not None:
                push_rule("download_invalid_content_disposition")
            return val[1:]
        return val[1:-1]
    if '"' in val or "'" in val:
        if push_rule is not None:
            push_rule("download_invalid_content_disposition")
    return val


def _decode_rfc5987_value(raw_val: str, push_rule: Any) -> str | None:
    val = raw_val
    if val.startswith('"'):
        if len(val) < 2 or not val.endswith('"') or _is_closing_quote_escaped(val):
            push_rule("download_invalid_content_disposition")
            return None
        val = val[1:-1]
    elif '"' in val:
        push_rule("download_invalid_content_disposition")
        return None
    elif (
        len(val) >= 2
        and val.startswith("'")
        and val.endswith("'")
        and len(val[1:-1].split("'")) >= 3
    ):
        val = val[1:-1]

    first_q = val.find("'")
    second_q = val.find("'", first_q + 1) if first_q != -1 else -1
    if first_q == -1 or second_q == -1:
        push_rule("download_invalid_content_disposition")
        return None
    charset = val[:first_q].strip().lower()
    encoded_val = val[second_q + 1 :]
    if charset not in ("", "utf-8", "utf8", "iso-8859-1", "us-ascii"):
        push_rule("download_invalid_content_disposition")
        return None
    if (
        _MALFORMED_PERCENT_RE.search(encoded_val) is not None
        or _IIS_UNICODE_ESCAPE_RE.search(encoded_val) is not None
        or _ENCODED_DOT_OR_SEP_RE.search(encoded_val) is not None
        or _has_percent_encoded_extension(encoded_val)
    ):
        push_rule("download_encoded_filename")
    if charset == "iso-8859-1":
        return re.sub(
            r"%([0-9a-fA-F]{2})",
            lambda m: chr(int(m.group(1), 16)),
            encoded_val,
        )
    decoded_opt = _decode_percent_runs_strict_utf8(encoded_val)
    if decoded_opt is None:
        push_rule("download_encoded_filename")
        return None
    return decoded_opt


def _parse_content_disposition(
    header: str,
) -> tuple[list[str], list[str], list[str]]:
    extended_filenames: list[str] = []
    plain_filenames: list[str] = []
    invalid_rule_ids: list[str] = []

    def push_rule(rule_id: str) -> None:
        if rule_id not in invalid_rule_ids:
            invalid_rule_ids.append(rule_id)

    if _has_null_byte(header):
        push_rule("download_null_byte_filename")
    if _CONTROL_OR_CRLF_RE.search(header) is not None:
        push_rule("download_control_char_filename")
    if _has_bidi_or_invisible_char(header):
        push_rule("download_bidi_or_invisible_filename")

    continuations: dict[int, tuple[bool, str]] = {}

    parts, unclosed_quote = _split_content_disposition_params(header)
    if unclosed_quote:
        push_rule("download_invalid_content_disposition")
    for raw_param in parts:
        param = raw_param.strip()
        if not param or "=" not in param:
            continue
        key, val = param.split("=", 1)
        key = key.strip().lower()
        val = val.strip()

        if key == "filename":
            plain_filenames.append(_unquote_disposition_value(val, push_rule))
        elif key == "filename*":
            decoded = _decode_rfc5987_value(val, push_rule)
            if decoded is not None:
                extended_filenames.append(decoded)
        else:
            cont_match = _RFC2231_CONT_KEY_RE.match(key)
            if cont_match is not None:
                idx_str = cont_match.group(1)
                is_encoded = cont_match.group(2) == "*"
                if len(idx_str) > 1 and idx_str.startswith("0"):
                    push_rule("download_invalid_content_disposition")
                    continue
                sec_idx = int(idx_str, 10)
                if sec_idx < 0 or sec_idx >= _MAX_RFC2231_SECTIONS or sec_idx in continuations:
                    push_rule("download_invalid_content_disposition")
                    continue
                continuations[sec_idx] = (is_encoded, val)

    if continuations:
        if not all(idx in continuations for idx in range(len(continuations))):
            push_rule("download_invalid_content_disposition")

        ordered_keys = sorted(continuations.keys())
        first_section = continuations.get(0)
        if first_section is not None and first_section[0]:
            combined_raw = first_section[1]
            if (
                len(combined_raw) >= 2
                and combined_raw.startswith('"')
                and combined_raw.endswith('"')
            ):
                combined_raw = combined_raw[1:-1]
            for sec_idx in ordered_keys:
                if sec_idx == 0:
                    continue
                sec_enc, sec_val = continuations[sec_idx]
                if sec_enc:
                    seg = (
                        sec_val[1:-1]
                        if len(sec_val) >= 2
                        and sec_val.startswith('"')
                        and sec_val.endswith('"')
                        else sec_val
                    )
                else:
                    seg = _unquote_disposition_value(sec_val, push_rule)
                combined_raw += seg
            decoded = _decode_rfc5987_value(combined_raw, push_rule)
            if decoded is not None:
                extended_filenames.append(decoded)
        else:
            combined_plain_parts: list[str] = []
            for sec_idx in ordered_keys:
                sec_enc, sec_val = continuations[sec_idx]
                if sec_enc:
                    push_rule("download_invalid_content_disposition")
                combined_plain_parts.append(
                    _unquote_disposition_value(sec_val, push_rule)
                )
            combined_plain = "".join(combined_plain_parts)
            if combined_plain:
                extended_filenames.append(combined_plain)

    return extended_filenames, plain_filenames, invalid_rule_ids


def _inspect_url_filename_segment(raw_url: str) -> tuple[list[str], list[str]]:
    invalid_rule_ids: list[str] = []
    extensions: list[str] = []

    def push_rule(rule_id: str) -> None:
        if rule_id not in invalid_rule_ids:
            invalid_rule_ids.append(rule_id)

    def push_ext(ext: str | None) -> None:
        if ext and ext not in extensions:
            extensions.append(ext)

    if _has_null_byte(raw_url):
        push_rule("download_null_byte_filename")
    if _CONTROL_OR_CRLF_RE.search(raw_url) is not None:
        push_rule("download_control_char_filename")
    if _has_bidi_or_invisible_char(raw_url):
        push_rule("download_bidi_or_invisible_filename")

    clean = raw_url.strip()
    if "?" in clean:
        clean = clean.split("?", 1)[0]
    if "#" in clean:
        clean = clean.split("#", 1)[0]

    if "\\" in clean:
        push_rule("download_path_traversal_filename")

    scheme_match = _URL_SCHEME_AUTHORITY_RE.match(clean)
    if scheme_match:
        after_slashes = clean[scheme_match.end() :]
        first_slash = after_slashes.find("/")
        if first_slash == -1:
            return invalid_rule_ids, extensions
        pathname = after_slashes[first_slash:]
    else:
        pathname = clean

    if _URL_TRAVERSAL_SEG_RE.search(pathname) is not None:
        push_rule("download_path_traversal_filename")

    if not pathname or pathname.endswith("/"):
        return invalid_rule_ids, extensions

    segment = pathname.rsplit("/", 1)[-1]
    if not segment:
        return invalid_rule_ids, extensions

    push_ext(_extract_extension_from_name(segment))

    if _has_unicode_filename_spoof(segment):
        push_rule("download_unicode_spoof_filename")
        push_ext(_extract_extension_from_name(unicodedata.normalize("NFKC", segment)))

    if "%" in segment:
        if (
            _MALFORMED_PERCENT_RE.search(segment) is not None
            or _IIS_UNICODE_ESCAPE_RE.search(segment) is not None
            or _ENCODED_DOT_OR_SEP_RE.search(segment) is not None
        ):
            push_rule("download_encoded_filename")
        if _has_percent_encoded_extension(segment):
            push_rule("download_encoded_extension")

        current = segment
        for _ in range(5):
            decoded = _decode_percent_runs_strict_utf8(current)
            if decoded is None:
                push_rule("download_encoded_filename")
                break
            if decoded == current:
                break
            current = decoded
            if (
                _CONTROL_OR_CRLF_RE.search(current) is not None
                or "/" in current
                or "\\" in current
                or current == ".."
                or _TRAVERSAL_SEG_RE.search(current) is not None
            ):
                push_rule("download_encoded_filename")
            if _has_bidi_or_invisible_char(current):
                push_rule("download_bidi_or_invisible_filename")
            if _has_unicode_filename_spoof(current):
                push_rule("download_unicode_spoof_filename")
                push_ext(
                    _extract_extension_from_name(unicodedata.normalize("NFKC", current))
                )
            push_ext(_extract_extension_from_name(current))

    return invalid_rule_ids, extensions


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

    candidate_extensions: list[str] = []

    def push_candidate_ext(ext: str | None) -> None:
        if ext and ext not in candidate_extensions:
            candidate_extensions.append(ext)

    primary_filename_ext: str | None = None
    has_explicit_filename = False
    disposition_filename_ext: str | None = None
    has_disposition_filename = False
    primary_url_ext: str | None = None
    has_extensionless_filename_candidate = False

    if inp.filename is not None:
        has_explicit_filename = True
        fn_rules, fn_exts = _inspect_filename_candidate(inp.filename)
        for rule_id in fn_rules:
            add_finding("invalid_filename", rule_id, "block")
        if not fn_exts:
            has_extensionless_filename_candidate = True
        else:
            primary_filename_ext = fn_exts[0]
        for ext in fn_exts:
            push_candidate_ext(ext)

    if inp.content_disposition is not None:
        ext_names, plain_names, cd_rules = _parse_content_disposition(
            inp.content_disposition
        )
        for rule_id in cd_rules:
            add_finding("invalid_filename", rule_id, "block")
        has_extended_cd = len(ext_names) > 0
        if has_extended_cd or len(plain_names) > 0:
            has_disposition_filename = True

        for cd_name in ext_names:
            name_rules, name_exts = _inspect_filename_candidate(cd_name)
            for rule_id in name_rules:
                add_finding("invalid_filename", rule_id, "block")
            if not name_exts:
                has_extensionless_filename_candidate = True
            elif disposition_filename_ext is None:
                disposition_filename_ext = name_exts[0]
            for ext in name_exts:
                push_candidate_ext(ext)

        for cd_name in plain_names:
            name_rules, name_exts = _inspect_filename_candidate(cd_name)
            for rule_id in name_rules:
                add_finding("invalid_filename", rule_id, "block")
            if not name_exts:
                has_extensionless_filename_candidate = True
            elif not has_extended_cd and disposition_filename_ext is None:
                disposition_filename_ext = name_exts[0]
            for ext in name_exts:
                push_candidate_ext(ext)

    if inp.url is not None:
        url_rules, url_exts = _inspect_url_filename_segment(inp.url)
        for rule_id in url_rules:
            add_finding("invalid_filename", rule_id, "block")
        if url_exts:
            primary_url_ext = url_exts[0]
        for ext in url_exts:
            push_candidate_ext(ext)

    norm_ct = _normalize_content_type(inp.content_type)
    extension = (
        primary_filename_ext
        if has_explicit_filename
        else (disposition_filename_ext if has_disposition_filename else primary_url_ext)
    )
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

    for candidate_ext in candidate_extensions:
        if candidate_ext in _DANGEROUS_EXTENSIONS:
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
    any_zip_doc_ext = any(
        e in _ZIP_CONTAINER_DOCUMENT_EXTENSIONS for e in candidate_extensions
    )
    is_zip_doc_mime = norm_ct in _ZIP_CONTAINER_DOCUMENT_MIMES
    is_archive_ext = any(e in _ARCHIVE_EXTENSIONS for e in candidate_extensions)
    is_archive_mime = norm_ct in _ARCHIVE_CONTENT_TYPES

    if expected_from_ext and expected_from_mime and expected_from_ext != expected_from_mime:
        add_finding(
            "content_mismatch",
            f"download_mismatch:{expected_from_ext}_vs_{expected_from_mime}",
            "block",
        )
    for cand_ext in candidate_extensions:
        cand_expected = _EXTENSION_EXPECTED_MAGIC.get(cand_ext)
        if cand_expected and expected_from_mime and cand_expected != expected_from_mime:
            add_finding(
                "content_mismatch",
                f"download_mismatch:{cand_expected}_vs_{expected_from_mime}",
                "block",
            )

    if (
        (is_archive_ext and is_zip_doc_mime)
        or (is_archive_ext and any_zip_doc_ext)
        or (is_zip_doc_ext and is_archive_mime)
    ):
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

    # 5b. Validate archive inspection limits (F5: fail closed on NaN/Infinity/bool/invalid)
    # and run zero-decompression O(N) ZIP archive bomb, symlink & zip-slip header inspection.
    archive_limits_valid = (
        not isinstance(pol.max_archive_uncompressed_bytes, bool)
        and isinstance(pol.max_archive_uncompressed_bytes, (int, float))
        and math.isfinite(pol.max_archive_uncompressed_bytes)
        and pol.max_archive_uncompressed_bytes >= 0
        and not isinstance(pol.max_archive_compression_ratio, bool)
        and isinstance(pol.max_archive_compression_ratio, (int, float))
        and math.isfinite(pol.max_archive_compression_ratio)
        and pol.max_archive_compression_ratio >= 1
        and not isinstance(pol.max_archive_entries, bool)
        and isinstance(pol.max_archive_entries, (int, float))
        and math.isfinite(pol.max_archive_entries)
        and pol.max_archive_entries >= 0
    )
    if not archive_limits_valid:
        add_finding("invalid_size", "download_invalid_archive_limits", "block")
    elif detected == "zip" and inp.data is not None and len(inp.data) >= 30:
        for z_reason, z_rule_id in _inspect_zip_archive_headers(
            inp.data,
            pol.max_archive_uncompressed_bytes,
            pol.max_archive_compression_ratio,
            pol.max_archive_entries,
        ):
            add_finding(z_reason, z_rule_id, "block")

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
                f"download_archive:{detected}" if detected else "download_archive",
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
                "download_content_type_not_allowed",
                "block",
            )

    if pol.allowed_extensions:
        allowed_exts = {
            (e.strip().lower() if e.strip().startswith(".") else f".{e.strip().lower()}")
            for e in pol.allowed_extensions
            if e.strip()
        }
        if has_extensionless_filename_candidate or not candidate_extensions:
            add_finding(
                "extension_not_allowed",
                "download_extension_not_allowed",
                "block",
            )
        for cand_ext in candidate_extensions:
            if cand_ext not in allowed_exts:
                add_finding(
                    "extension_not_allowed",
                    "download_extension_not_allowed",
                    "block",
                )

    recovery_hint = (
        None
        if verdict == "allow"
        else resolve_recovery_hint(
            category="download",
            reason=reasons[0] if reasons else None,
            rule_id=rule_ids[0] if rule_ids else None,
        )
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
        recovery_hint=recovery_hint,
    )


def _deny_sanitized_target(reason: str, rule_id: str) -> SanitizedDownloadTarget:
    return SanitizedDownloadTarget(
        allowed=False,
        reason=reason,
        rule_id=rule_id,
        recovery_hint=resolve_recovery_hint(
            category="download", reason=reason, rule_id=rule_id
        ),
    )


def sanitize_download_target(
    filename: str,
    target_root: str | os.PathLike[str],
) -> SanitizedDownloadTarget:
    """Validate and confine a download filename strictly inside `target_root`.

    Uses symlink-safe realpath confinement from `paths`, failing closed on traversal,
    control/CRLF/bidi chars, Windows reserved/short names, percent-encoded extensions,
    Unicode NFKC spoofs, deny globs, symlink escapes, and pre-existing symlink targets.
    """
    try:
        root_str = os.fspath(target_root)
    except TypeError:
        return _deny_sanitized_target(
            "outside_allow_roots", "download_invalid_target_root"
        )

    if not isinstance(root_str, str) or not root_str.strip() or _has_null_byte(root_str):
        return _deny_sanitized_target(
            "outside_allow_roots", "download_invalid_target_root"
        )

    if not isinstance(filename, str) or len(filename) == 0:
        return _deny_sanitized_target("invalid_filename", "download_invalid_filename")

    if filename != filename.strip() or filename != filename.rstrip(". "):
        return _deny_sanitized_target("invalid_filename", "download_invalid_filename")

    fn_rules, _ = _inspect_filename_candidate(filename)
    if fn_rules:
        return _deny_sanitized_target("invalid_filename", fn_rules[0])

    # F3: Strip trailing slashes and `/.` segments (preserving `/` and Windows drive roots like `C:\`)
    # before calling os.lstat so `symlink_root/` cannot dereference and bypass symlink confinement.
    lstat_root = root_str
    while True:
        if lstat_root and all(ch in "/\\" for ch in lstat_root):
            lstat_root = lstat_root[0]
            break
        if (
            len(lstat_root) >= 3
            and lstat_root[0].isalpha()
            and lstat_root[1] == ":"
            and all(ch in "/\\" for ch in lstat_root[2:])
        ):
            lstat_root = lstat_root[:3]
            break
        stripped = lstat_root.rstrip("/\\")
        if stripped != lstat_root:
            lstat_root = stripped
            continue
        if (lstat_root.endswith("/.") or lstat_root.endswith("\\.")) and len(lstat_root) > 2:
            lstat_root = lstat_root[:-2]
            continue
        break

    try:
        root_st = os.lstat(lstat_root)
        if stat.S_ISLNK(root_st.st_mode):
            return _deny_sanitized_target(
                "outside_allow_roots", "download_symlink_target"
            )
    except OSError as err:
        if err.errno == errno.ELOOP:
            return _deny_sanitized_target("symlink_loop", "path_symlink_loop")

    try:
        resolved_root = resolve_path_symlink_safe(root_str)
    except SymlinkLoopError:
        return _deny_sanitized_target("symlink_loop", "path_symlink_loop")
    except OSError as err:
        if err.errno == errno.ELOOP:
            return _deny_sanitized_target("symlink_loop", "path_symlink_loop")
        return _deny_sanitized_target(
            "outside_allow_roots", "download_invalid_target_root"
        )

    candidate_path = os.path.join(resolved_root, filename)

    try:
        st = os.lstat(candidate_path)
        if stat.S_ISLNK(st.st_mode):
            return _deny_sanitized_target(
                "outside_allow_roots", "download_symlink_target"
            )
    except OSError as err:
        if err.errno == errno.ELOOP:
            return _deny_sanitized_target("symlink_loop", "path_symlink_loop")

    path_check = check_path(
        candidate_path,
        allow_roots=[resolved_root],
        use_default_deny_globs=True,
        base_dir=resolved_root,
    )
    if not path_check.allowed or path_check.resolved_path is None:
        return _deny_sanitized_target(
            path_check.reason or "outside_allow_roots",
            path_check.rule_id or "path_outside_allow_roots",
        )

    return SanitizedDownloadTarget(
        allowed=True,
        safe_filename=filename,
        resolved_path=path_check.resolved_path,
    )


def write_download_safe(
    target_root: str | os.PathLike[str],
    item: DownloadInspectionInput | Mapping[str, Any],
    policy: DownloadPolicyOptions | Mapping[str, Any] | None = None,
) -> SafeDownloadWriteResult:
    """Inspect a download payload and write it atomically inside `target_root` using
    `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` with mode `0o600` (non-executable).
    """
    inp = _coerce_download_input(item)
    inspection = inspect_download(inp, policy)
    if inspection.verdict != "allow":
        reason = inspection.reasons[0] if inspection.reasons else "executable_magic"
        rule_id = inspection.rule_ids[0] if inspection.rule_ids else "download_blocked"
        return SafeDownloadWriteResult(
            allowed=False,
            written=False,
            auto_execute=False,
            inspection=inspection,
            reason=reason,
            rule_id=rule_id,
            recovery_hint=inspection.recovery_hint
            or resolve_recovery_hint(
                category="download", reason=reason, rule_id=rule_id
            ),
        )

    if not inp.filename or inp.data is None:
        reason = "invalid_filename" if not inp.filename else "invalid_size"
        rule_id = (
            "download_invalid_filename" if not inp.filename else "download_invalid_size"
        )
        return SafeDownloadWriteResult(
            allowed=False,
            written=False,
            auto_execute=False,
            inspection=inspection,
            reason=reason,
            rule_id=rule_id,
            recovery_hint=resolve_recovery_hint(
                category="download", reason=reason, rule_id=rule_id
            ),
        )

    target = sanitize_download_target(inp.filename, target_root)
    if not target.allowed or target.resolved_path is None or target.safe_filename is None:
        reason = target.reason or "invalid_filename"
        rule_id = target.rule_id or "download_invalid_filename"
        return SafeDownloadWriteResult(
            allowed=False,
            written=False,
            auto_execute=False,
            inspection=inspection,
            reason=reason,
            rule_id=rule_id,
            recovery_hint=target.recovery_hint
            or resolve_recovery_hint(
                category="download", reason=reason, rule_id=rule_id
            ),
        )

    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
    )
    raw_bytes = bytes(inp.data)
    fd: int | None = None
    try:
        fd = os.open(target.resolved_path, flags, 0o600)
        view = memoryview(raw_bytes)
        total = 0
        while total < len(raw_bytes):
            written = os.write(fd, view[total:])
            if written <= 0:
                raise OSError("short write")
            total += written
    except OSError as err:
        is_symlink_err = err.errno in (errno.ELOOP, errno.EEXIST)
        reason = "symlink_loop" if err.errno == errno.ELOOP else "outside_allow_roots"
        rule_id = "download_symlink_target" if is_symlink_err else "download_write_failed"
        return SafeDownloadWriteResult(
            allowed=False,
            written=False,
            auto_execute=False,
            inspection=inspection,
            reason=reason,
            rule_id=rule_id,
            recovery_hint=resolve_recovery_hint(
                category="download", reason=reason, rule_id=rule_id
            ),
        )
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass

    return SafeDownloadWriteResult(
        allowed=True,
        written=True,
        auto_execute=False,
        safe_filename=target.safe_filename,
        resolved_path=target.resolved_path,
        inspection=inspection,
    )
