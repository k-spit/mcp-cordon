"""Download content-type, magic-byte, mismatch, and zero-auto-execution parity tests."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path

import pytest

from mcp_cordon import (
    DownloadInspectionInput,
    DownloadPolicyOptions,
    DownloadSizeLimiter,
    DownloadSizeLimitError,
    detect_magic_file_type,
    inspect_download,
    sanitize_download_target,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
DOWNLOAD_VECTORS_PATH = REPO_ROOT / "spec" / "corpus" / "download-vectors.json"


def test_shared_download_vectors_with_zero_auto_execute_invariant() -> None:
    vectors = json.loads(DOWNLOAD_VECTORS_PATH.read_text(encoding="utf-8"))
    for tc in vectors["cases"]:
        data = bytes.fromhex(tc["magicHex"]) if "magicHex" in tc else None
        res = inspect_download(
            DownloadInspectionInput(
                url=tc.get("url"),
                filename=tc.get("filename"),
                content_disposition=tc.get("contentDisposition"),
                content_type=tc.get("contentType"),
                byte_length=tc.get("byteLength"),
                data=data,
            ),
            tc.get("policy"),
        )
        assert res.auto_execute is False, f"Case {tc['id']} auto_execute invariant"
        assert res.verdict == tc["expectedVerdict"], f"Case {tc['id']} verdict"
        if "expectedDetectedType" in tc:
            assert res.detected_type == tc["expectedDetectedType"], (
                f"Case {tc['id']} detected_type"
            )
        for expected_reason in tc.get("expectedReasonsInclude", []):
            assert expected_reason in res.reasons, (
                f"Case {tc['id']} missing {expected_reason}, got {res.reasons}"
            )


def test_tar_ustar_and_adversarial_download_edge_cases() -> None:
    tar_header = bytearray(512)
    tar_header[257:262] = b"ustar"
    assert detect_magic_file_type(tar_header) == "tar"

    tar_res = inspect_download(
        {
            "filename": "archive.tar",
            "content_type": "application/x-tar",
            "data": bytes(tar_header),
        }
    )
    assert tar_res.verdict == "quarantine"
    assert tar_res.auto_execute is False
    assert tar_res.detected_type == "tar"
    assert "archive_content" in tar_res.reasons

    trailing_dot = inspect_download(
        {"filename": "payload.exe.  ", "content_type": "text/plain", "data": b"hello"}
    )
    assert trailing_dot.verdict == "block"
    assert trailing_dot.auto_execute is False
    assert "dangerous_extension" in trailing_dot.reasons

    url_sh = inspect_download(
        {
            "url": "https://cdn.example.com/drop/script.sh?download=1",
            "filename": "notes.txt",
            "content_type": "text/plain",
            "data": b"echo hi",
        }
    )
    assert url_sh.verdict == "block"
    assert "dangerous_extension" in url_sh.reasons

    neg_size = inspect_download(
        {"filename": "doc.pdf", "content_type": "application/pdf", "byte_length": -1}
    )
    assert neg_size.verdict == "block"
    assert "invalid_size" in neg_size.reasons

    disallowed = inspect_download(
        {
            "filename": "image.png",
            "content_type": "image/png",
            "data": bytes.fromhex("89504e470d0a1a0a"),
        },
        DownloadPolicyOptions(
            allowed_content_types=("application/pdf",),
            allowed_extensions=(".pdf",),
        ),
    )
    assert disallowed.verdict == "block"
    assert "content_type_not_allowed" in disallowed.reasons
    assert "extension_not_allowed" in disallowed.reasons

    blocked_zip = inspect_download(
        {
            "filename": "bundle.zip",
            "content_type": "application/zip",
            "data": bytes.fromhex("504b030414000000"),
        },
        DownloadPolicyOptions(archive_action="block"),
    )
    assert blocked_zip.verdict == "block"
    assert blocked_zip.auto_execute is False

    # NB6: fail closed on NaN or negative max_bytes
    nan_max = inspect_download(
        {"filename": "report.pdf", "content_type": "application/pdf", "byte_length": 999_999_999},
        {"max_bytes": float("nan")},
    )
    assert nan_max.verdict == "block"
    assert "invalid_size" in nan_max.reasons

    neg_max = inspect_download(
        {"filename": "notes.txt", "content_type": "text/plain", "byte_length": 5},
        DownloadPolicyOptions(max_bytes=-1),
    )
    assert neg_max.verdict == "block"
    assert "invalid_size" in neg_max.reasons

    # N1: memoryview sniffing without full copy
    mv = memoryview(b"\x89PNG\r\n\x1a\n" + b"\x00" * 1024)
    assert detect_magic_file_type(mv) == "png"

    # N2: bool byte_length rejected and not echoed as byte_length=True
    bool_size = inspect_download({"filename": "notes.txt", "byte_length": True})
    assert bool_size.verdict == "block"
    assert "invalid_size" in bool_size.reasons
    assert bool_size.byte_length is None

    # N5: bzip2 and xz magic sniffers
    assert detect_magic_file_type(bytes.fromhex("425a6839")) == "bzip2"
    assert detect_magic_file_type(bytes.fromhex("fd377a585a00")) == "xz"


def test_p1_4_content_disposition_target_sanitization_and_stream_limiter(
    tmp_path: Path,
) -> None:
    # Benign RFC 5987 Content-Disposition allowed
    benign_cd = inspect_download(
        {
            "content_disposition": "attachment; filename*=UTF-8''quarterly%20report.pdf",
            "content_type": "application/pdf",
            "data": bytes.fromhex("255044462d312e370a"),
            "byte_length": 10,
        }
    )
    assert benign_cd.verdict == "allow"
    assert benign_cd.extension == ".pdf"

    # Dual filename= + filename*= catches spoof in either parameter
    spoofed_dual = inspect_download(
        {
            "content_disposition": 'attachment; filename="safe.pdf"; filename*=UTF-8\'\'evil.ex%65',
            "content_type": "application/pdf",
        }
    )
    assert spoofed_dual.verdict == "block"
    assert "invalid_filename" in spoofed_dual.reasons
    assert "dangerous_extension" in spoofed_dual.reasons

    # URL percent-encoded extension
    url_enc = inspect_download(
        {"url": "https://cdn.example.com/files/evil%2eexe", "content_type": "text/plain"}
    )
    assert url_enc.verdict == "block"
    assert "invalid_filename" in url_enc.reasons
    assert "dangerous_extension" in url_enc.reasons

    # sanitize_download_target confinement & symlink escape inside target_root
    target_root = tmp_path / "downloads"
    outside = tmp_path / "outside"
    target_root.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("secret\n", encoding="utf-8")
    os.symlink(outside / "secret.txt", target_root / "escape.txt")
    os.symlink(target_root / "other.txt", target_root / "internal-link.txt")

    ok = sanitize_download_target("report.pdf", target_root)
    assert ok.allowed is True
    assert ok.safe_filename == "report.pdf"
    assert ok.resolved_path == str(target_root / "report.pdf")

    for bad_name in [
        "../../etc/cron.d/pwn.txt",
        "..\\..\\evil.txt",
        "/etc/passwd.txt",
        "evil\r\n.txt",
        "payload\uff0eexe",
        "payload%2eexe",
        "evil.ex%65",
        "CON.txt",
        "EVIL~1.TXT",
        ".env",
        "escape.txt",
        "internal-link.txt",
    ]:
        res = sanitize_download_target(bad_name, target_root)
        assert res.allowed is False, f"Expected {bad_name!r} rejected"

    # Spoofed Content-Length: 100 vs 2 MiB chunked stream
    max_bytes = 256 * 1024
    assert (
        inspect_download(
            {"filename": "report.txt", "content_type": "text/plain", "byte_length": 100},
            {"max_bytes": max_bytes},
        ).verdict
        == "allow"
    )

    stream_2mib = io.BytesIO(b"A" * (2 * 1024 * 1024))
    limiter = DownloadSizeLimiter(max_bytes)
    with pytest.raises(DownloadSizeLimitError):
        limiter.read_stream(stream_2mib, chunk_size=64 * 1024)
    assert limiter.exceeded is True
    assert limiter.bytes_received == max_bytes + 64 * 1024

    # F-01: RFC 2231 continuations (benign, encoded spoof, non-contiguous) & reverse dual filename*
    benign_cont = inspect_download(
        {
            "content_disposition": 'attachment; filename*0="quarterly_"; filename*1="report.pdf"',
            "content_type": "application/pdf",
            "data": bytes.fromhex("255044462d312e370a"),
            "byte_length": 10,
        }
    )
    assert benign_cont.verdict == "allow"
    assert benign_cont.extension == ".pdf"

    encoded_cont = inspect_download(
        {
            "content_disposition": "attachment; filename*0*=UTF-8''evil.ex; filename*1*=%65",
            "content_type": "text/plain",
        }
    )
    assert encoded_cont.verdict == "block"
    assert "invalid_filename" in encoded_cont.reasons
    assert "dangerous_extension" in encoded_cont.reasons

    gap_cont = inspect_download(
        {
            "content_disposition": 'attachment; filename*1="safe.pdf"',
            "content_type": "application/pdf",
        }
    )
    assert gap_cont.verdict == "block"
    assert "invalid_filename" in gap_cont.reasons

    reverse_dual = inspect_download(
        {
            "content_disposition": 'attachment; filename="payload.zip"; filename*=UTF-8\'\'memo.docx',
            "data": bytes.fromhex("504b030414000000"),
            "byte_length": 1024,
        },
        {"archive_action": "block"},
    )
    assert reverse_dual.verdict == "block"
    assert "archive_content" in reverse_dual.reasons

    # F-06 & R2-01: Windows superscript/fullwidth reserved names & quote filenames rejected in sanitize_download_target
    assert sanitize_download_target("COM\u00b9.txt", target_root).allowed is False
    assert sanitize_download_target("\uff23\uff2f\uff2e.txt", target_root).allowed is False
    quote_target = sanitize_download_target('payload.exe"', target_root)
    assert quote_target.allowed is False
    assert quote_target.reason == "invalid_filename"
    assert sanitize_download_target("O'Brien_Report.pdf", target_root).allowed is True

    # R2-01: Raw filename trailing single-quote smuggling after dangerous extension rejected
    raw_trailing_quote = inspect_download(
        {"filename": "payload.exe'", "content_type": "text/plain"}
    )
    assert raw_trailing_quote.verdict == "block"
    assert "invalid_filename" in raw_trailing_quote.reasons
    assert "dangerous_extension" in raw_trailing_quote.reasons

    # R2-02: Extensionless filename* does not fall back to decoy plain filename extension
    dotfile_cd = inspect_download(
        {
            "content_disposition": "attachment; filename=\"decoy.pdf\"; filename*=UTF-8''.bashrc",
            "content_type": "application/pdf",
            "data": b"%PDF-1.7\n",
        },
        {"allowed_extensions": [".pdf"]},
    )
    assert dotfile_cd.verdict == "block"
    assert dotfile_cd.extension is None
    assert "extension_not_allowed" in dotfile_cd.reasons
