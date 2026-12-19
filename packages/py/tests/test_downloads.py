"""Download content-type, magic-byte, mismatch, and zero-auto-execution parity tests."""

from __future__ import annotations

import json
from pathlib import Path

from mcp_cordon import (
    DownloadInspectionInput,
    DownloadPolicyOptions,
    detect_magic_file_type,
    inspect_download,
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
