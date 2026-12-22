"""Path confinement, symlink safety, deny globs, URI parsing, and project exclusion tests."""

from __future__ import annotations

from collections import UserDict, UserList
from dataclasses import dataclass
import os
import time
from pathlib import Path
from types import MappingProxyType

import pytest

from mcp_cordon import check_path, glob_to_regex, inspect_value_paths
from mcp_cordon.paths import _is_inside_root


@pytest.fixture()
def sandbox(tmp_path: Path) -> dict[str, Path]:
    allow_root = tmp_path / "workspace"
    sibling_secret = tmp_path / "workspace-secret"
    outside_dir = tmp_path / "outside"

    (allow_root / "src").mkdir(parents=True)
    (allow_root / "memory").mkdir(parents=True)
    (allow_root / "work" / "corp").mkdir(parents=True)
    sibling_secret.mkdir(parents=True)
    outside_dir.mkdir(parents=True)

    (allow_root / "src" / "app.py").write_text("ok = True\n", encoding="utf-8")
    (allow_root / "memory" / "incorporate.md").write_text("# Notes\n", encoding="utf-8")
    (allow_root / "work" / "corp" / "notes.md").write_text("# Private\n", encoding="utf-8")
    (allow_root / ".env").write_text("FOO=bar\n", encoding="utf-8")
    (sibling_secret / "data.txt").write_text("sibling secret\n", encoding="utf-8")
    (outside_dir / "passwd.txt").write_text("outside file\n", encoding="utf-8")

    # Symlink to existing outside file
    os.symlink(outside_dir / "passwd.txt", allow_root / "src" / "escape-link.txt")
    # Symlink dir pointing outside
    os.symlink(outside_dir, allow_root / "escape-dir")
    # Dangling symlink pointing outside
    os.symlink(outside_dir / "future-secret.txt", allow_root / "dangling-escape.txt")
    # Symlink inside allow_root pointing to .env
    os.symlink(allow_root / ".env", allow_root / "src" / "innocent.txt")

    return {
        "allow_root": allow_root,
        "sibling_secret": sibling_secret,
        "outside_dir": outside_dir,
    }


def test_null_bytes_rejected_immediately(sandbox: dict[str, Path]) -> None:
    root = str(sandbox["allow_root"])
    res_raw = check_path(f"{root}/src/app.py\x00.txt", allow_roots=[root])
    assert res_raw.allowed is False
    assert res_raw.reason == "null_byte"
    assert res_raw.rule_id == "path_null_byte"

    res_enc = check_path(f"file://{root}/src/app.py%00.txt", allow_roots=[root])
    assert res_enc.allowed is False
    assert res_enc.reason == "null_byte"
    assert res_enc.rule_id == "path_null_byte"


def test_allows_valid_files_nonexistent_targets_and_file_uri(
    sandbox: dict[str, Path],
) -> None:
    root = sandbox["allow_root"]
    assert check_path(str(root / "src" / "app.py"), allow_roots=[str(root)]).allowed is True
    assert (
        check_path(
            str(root / "src" / "new-subdir" / "output.txt"), allow_roots=[str(root)]
        ).allowed
        is True
    )
    assert (
        check_path((root / "src" / "app.py").as_uri(), allow_roots=[str(root)]).allowed
        is True
    )


def test_blocks_traversal_sibling_prefix_and_symlink_escapes(
    sandbox: dict[str, Path],
) -> None:
    root = sandbox["allow_root"]
    sibling = sandbox["sibling_secret"]

    traversal = check_path(
        os.path.join(str(root), "..", "outside", "passwd.txt"),
        allow_roots=[str(root)],
    )
    assert traversal.allowed is False
    assert traversal.reason == "outside_allow_roots"

    sibling_res = check_path(str(sibling / "data.txt"), allow_roots=[str(root)])
    assert sibling_res.allowed is False
    assert sibling_res.reason == "outside_allow_roots"

    sym_file = check_path(str(root / "src" / "escape-link.txt"), allow_roots=[str(root)])
    assert sym_file.allowed is False
    assert sym_file.reason == "outside_allow_roots"

    sym_dir = check_path(str(root / "escape-dir" / "new.txt"), allow_roots=[str(root)])
    assert sym_dir.allowed is False
    assert sym_dir.reason == "outside_allow_roots"

    dangling = check_path(str(root / "dangling-escape.txt"), allow_roots=[str(root)])
    assert dangling.allowed is False
    assert dangling.reason == "outside_allow_roots"

    sym_env = check_path(str(root / "src" / "innocent.txt"), allow_roots=[str(root)])
    assert sym_env.allowed is False
    assert sym_env.reason == "denied_glob"


def test_default_deny_globs_case_insensitive_and_opt_out(
    sandbox: dict[str, Path],
) -> None:
    root = sandbox["allow_root"]
    sensitive = [
        str(root / ".env"),
        str(root / ".ENV"),
        str(root / ".env.production"),
        str(root / ".ssh" / "id_rsa"),
        str(root / ".SSH" / "ID_RSA"),
        str(root / ".ssh" / "id_ed25519"),
        str(root / ".aws" / "credentials"),
        str(root / ".AWS" / "CREDENTIALS"),
        str(root / ".gnupg" / "secring.gpg"),
        str(root / ".git" / "config"),
        str(root / ".GIT" / "CONFIG"),
        str(root / "certs" / "server.pem"),
        str(root / "certs" / "server.PEM"),
        str(root / "certs" / "private.key"),
        "../../.ssh/id_rsa",
    ]
    for path_str in sensitive:
        res = check_path(path_str, base_dir=str(root))
        assert res.allowed is False, f"Expected {path_str} to be blocked"
        assert res.reason == "denied_glob"

    # Case-sensitive opt-in allows .ENV
    assert (
        check_path(
            str(root / ".ENV"),
            allow_roots=[str(root)],
            base_dir=str(root),
            case_sensitive_globs=True,
        ).allowed
        is True
    )

    # Disabling defaults allows .env inside allow_root
    assert (
        check_path(
            str(root / ".env"),
            allow_roots=[str(root)],
            use_default_deny_globs=False,
        ).allowed
        is True
    )

    # Custom deny glob
    custom = check_path(
        str(root / "secrets" / "vault.yaml"),
        allow_roots=[str(root)],
        deny_globs=["**/vault.*"],
    )
    assert custom.allowed is False
    assert custom.reason == "denied_glob"

    # glob_to_regex('/**') and ReDoS check
    root_glob = glob_to_regex("/**")
    assert root_glob.search("") is None
    assert root_glob.search("/") is not None
    assert root_glob.search("/foo/bar") is not None

    evil_glob = glob_to_regex("**/**/**/**/**/**/**/**/**/**/secret.txt")
    t0 = time.perf_counter()
    assert evil_glob.search(("a/" * 5000) + "other.txt") is None
    assert (time.perf_counter() - t0) * 1000.0 < 50.0


def test_exclude_projects_segment_exact_and_case_insensitive(
    sandbox: dict[str, Path],
) -> None:
    root = sandbox["allow_root"]
    opts = {
        "allow_roots": [str(root)],
        "exclude_projects": ["corp"],
        "base_dir": str(root),
    }

    for blocked in [
        str(root / "work" / "corp" / "notes.md"),
        str(root / "WORK" / "CORP" / "notes.md"),
        str(root / "corp.md"),
        str(root / "CORP.json"),
    ]:
        res = check_path(blocked, opts)
        assert res.allowed is False
        assert res.reason == "excluded_project"

    for allowed in [
        str(root / "memory" / "incorporate.md"),
        str(root / "src" / "my-corps.ts"),
        str(root / "corporate" / "readme.md"),
    ]:
        assert check_path(allowed, opts).allowed is True


def test_relative_dangling_symlink_and_symlink_loops_fail_closed(
    sandbox: dict[str, Path],
) -> None:
    root = sandbox["allow_root"]
    outside_sub = sandbox["outside_dir"] / "sub"
    outside_sub.mkdir(parents=True)
    os.symlink(outside_sub, root / "linkdir")
    os.symlink("../pwned.txt", outside_sub / "dangling")

    res = check_path(str(root / "linkdir" / "dangling"), allow_roots=[str(root)])
    assert res.allowed is False
    assert res.reason == "outside_allow_roots"

    # Circular symlink loop -> symlink_loop
    os.symlink(root / "loop-b", root / "loop-a")
    os.symlink(root / "loop-a", root / "loop-b")
    loop_res = check_path(str(root / "loop-a"), allow_roots=[str(root)])
    assert loop_res.allowed is False
    assert loop_res.reason == "symlink_loop"

    # Deep dangling symlink chain (> 40) -> symlink_loop
    chain_dir = root / "symchain"
    chain_dir.mkdir()
    for i in range(45):
        os.symlink(chain_dir / f"link-{i + 1}", chain_dir / f"link-{i}")
    chain_res = check_path(str(chain_dir / "link-0"), allow_roots=[str(root)])
    assert chain_res.allowed is False
    assert chain_res.reason == "symlink_loop"


def test_file_and_non_file_uris_control_chars_and_double_encoded_traversals(
    sandbox: dict[str, Path],
) -> None:
    root = str(sandbox["allow_root"])
    opts = {"allow_roots": [root], "exclude_projects": ["corp"], "base_dir": root}

    # file: URI variants
    assert check_path("file:/etc/passwd", opts).reason == "outside_allow_roots"
    assert check_path(" file:///etc/passwd", opts).reason == "outside_allow_roots"
    assert check_path("file://localhost/..%2foutside/x", opts).reason == "invalid_uri"
    assert check_path("file://evil.example/share/x", opts).reason == "invalid_uri"
    assert check_path(f"file://{root}/.env?x=1", opts).reason == "invalid_uri"
    assert check_path(f"file://{root}/%ZZ", opts).reason == "invalid_uri"

    # Non-file URIs
    assert check_path("notes://app/.env%ZZ", opts).reason == "invalid_uri"
    assert check_path("notes://app/x%ZZ/%63orp/a.md", opts).reason == "invalid_uri"
    assert check_path("notes://app/%63orp/a.md", opts).reason == "excluded_project"
    assert check_path("notes://app/%2563orp/a.md", opts).reason == "excluded_project"
    assert check_path("notes://app/sub/../.env", opts).reason == "denied_glob"
    assert check_path("notes://app/view?file=../../.env", opts).reason == "denied_glob"
    assert check_path("notes:/app/.env?x=1", opts).reason == "denied_glob"
    assert check_path("notes:/corp/a.md", opts).reason == "excluded_project"
    assert check_path("notes:/app/readme.md?v=1", opts).allowed is True
    assert (
        check_path(
            "https://docs.example.com/v1/guides/mcp-security?ref=readme", opts
        ).allowed
        is True
    )

    # Windows drive path stays treated as filesystem path
    win_res = check_path(r"C:\Users\alice\.env", base_dir=root)
    assert win_res.allowed is False
    assert win_res.reason == "denied_glob"

    # WHATWG embedded control chars (\t, \n, \r, \x07) fail closed
    for bypass in [
        "fi\tle:///etc/passwd",
        "f\nile:///etc/passwd",
        "file\r:///etc/passwd",
        "n\totes://app/.env?x=1",
        f"file://{root}/\x07src/app.py",
        "notes://app/\x07safe.md",
    ]:
        res = check_path(bypass, opts)
        assert res.allowed is False
        assert res.reason == "invalid_uri"

    # Double- and multi-encoded plain traversals fail closed
    for encoded in [
        "%252e%252e%252f.env",
        "%252e%252e/.env",
        "%252e%252e%255c.env",
        "sub%252f..%252f.env",
        "%2525252525252e%2525252525252e%2525252525252f.env",
    ]:
        assert check_path(encoded, opts).allowed is False


def test_inspect_value_paths_nested_keys_and_max_depth(
    sandbox: dict[str, Path],
) -> None:
    root = sandbox["allow_root"]
    outside = sandbox["outside_dir"]
    opts = {
        "allow_roots": [str(root)],
        "exclude_projects": ["corp"],
        "base_dir": str(root),
    }

    findings = inspect_value_paths(
        {
            "files": [{"location": str(root / ".env")}],
            "sourcePath": "/etc/passwd",
            "dest_path": str(root / "work" / "corp" / "out.md"),
            "working_directory": str(outside),
            "resourceUri": "notes://corp/a.md",
            "folderPath": str(root / ".ssh" / "id_rsa"),
            "opaque1": "%2e%2e%2f.env",
            "opaque2": "fi\tle:///etc/passwd",
            "opaque3": "safe.txt%00.png",
            "opaque4": "%252e%252e%252f.env",
            "note": "Normal prose... with ellipsis is safe",
        },
        opts,
    )
    field_paths = {f.field_path for f in findings}
    assert {
        "files[0].location",
        "sourcePath",
        "dest_path",
        "working_directory",
        "resourceUri",
        "folderPath",
        "opaque1",
        "opaque2",
        "opaque3",
        "opaque4",
    }.issubset(field_paths)
    assert "note" not in field_paths

    # max_depth fail-closed
    deep: dict = {"path": "/etc/passwd"}
    for _ in range(80):
        deep = {"child": deep}
    deep_findings = inspect_value_paths(deep, {**opts, "max_depth": 32})
    assert any(f.reason == "max_depth_exceeded" for f in deep_findings)


def test_b2_symlink_dotdot_left_to_right_resolution(sandbox: dict[str, Path]) -> None:
    root = sandbox["allow_root"]
    outside = sandbox["outside_dir"]

    # 1. allow_roots escape via <symlink>/../secret.txt
    outside_sub = outside / "sub"
    outside_sub.mkdir(parents=True)
    (outside / "secret.txt").write_text("TOP SECRET\n", encoding="utf-8")
    os.symlink(outside_sub, root / "sublink")

    res_escape = check_path(str(root / "sublink" / ".." / "secret.txt"), allow_roots=[str(root)])
    assert res_escape.allowed is False
    assert res_escape.reason == "outside_allow_roots"

    # Relative symlink + ..
    os.symlink("../outside/sub", root / "rel_sublink")
    res_rel = check_path(str(root / "rel_sublink" / ".." / "secret.txt"), allow_roots=[str(root)])
    assert res_rel.allowed is False
    assert res_rel.reason == "outside_allow_roots"

    # 2. exclude_projects bypass via corplink -> ws/work/corp/sub
    corp_sub = root / "work" / "corp" / "sub"
    corp_sub.mkdir(parents=True)
    (root / "work" / "corp" / "private.md").write_text("private\n", encoding="utf-8")
    os.symlink(corp_sub, root / "corplink")

    res_proj = check_path(
        str(root / "corplink" / ".." / "private.md"),
        allow_roots=[str(root)],
        exclude_projects=["corp"],
    )
    assert res_proj.allowed is False
    assert res_proj.reason == "excluded_project"

    # 3. DEFAULT_DENY_GLOBS bypass via awslink -> ws/.aws/sso
    aws_sso = root / ".aws" / "sso"
    aws_sso.mkdir(parents=True)
    (root / ".aws" / "credentials").write_text("creds\n", encoding="utf-8")
    os.symlink(aws_sso, root / "awslink")

    res_aws = check_path(str(root / "awslink" / ".." / "credentials"), allow_roots=[str(root)])
    assert res_aws.allowed is False
    assert res_aws.reason == "denied_glob"


def test_b4_and_nb7_newline_glob_bypasses_redos_and_oserror_fail_closed(
    sandbox: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = sandbox["allow_root"]

    # B-4: Newline in path segment must NOT bypass ** deny globs
    res_env = check_path(f"{root}/dir\nname/.env", allow_roots=[str(root)])
    assert res_env.allowed is False
    assert res_env.reason == "denied_glob"

    res_ssh = check_path(f"{root}/dir\nname/.ssh/id_rsa", allow_roots=[str(root)])
    assert res_ssh.allowed is False
    assert res_ssh.reason == "denied_glob"

    # Strict \A...\Z anchor: trailing newline must not match exact glob
    assert glob_to_regex("foo").search("foo\n") is None
    assert glob_to_regex("a*").search("a\nb") is not None
    assert glob_to_regex("a?").search("a\n") is not None
    # Mixed ** and * backtracking semantics preserved accurately
    assert glob_to_regex("**/*a*b").search("/foo_a/bar_a_b") is not None
    assert glob_to_regex("**/*a*b").search("/foo_a/bar_c") is None

    # NB-7: Separated-wildcard ReDoS must finish in < 5ms
    sep_glob = glob_to_regex("*a" * 16 + "b")
    t0 = time.perf_counter()
    assert sep_glob.search("a" * 24 + "c") is None
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 5.0, f"Separated-wildcard glob took {elapsed_ms:.2f}ms"

    # NB-7: Non-ELOOP OSError (PermissionError) during lstat fails closed instead of crashing
    real_lstat = os.lstat

    def raising_lstat(path: str, *args: object, **kwargs: object) -> os.stat_result:
        if "forbidden_dir" in str(path):
            raise PermissionError(13, "Permission denied", path)
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", raising_lstat)
    perm_res = check_path(str(root / "forbidden_dir" / "file.txt"), allow_roots=[str(root)])
    assert perm_res.allowed is False
    assert perm_res.reason == "unresolvable_path"


def test_nb2_uri_query_keys_overencoding_backslashes_and_opaque_schemes(
    sandbox: dict[str, Path],
) -> None:
    root = str(sandbox["allow_root"])
    opts = {"allow_roots": [root], "exclude_projects": ["corp"], "base_dir": root}

    # 1. Query parameter keys without `=`
    assert check_path("notes://app/view?../../.env", opts).reason == "denied_glob"
    assert check_path("notes://app/view?work/corp/a.md", opts).reason == "excluded_project"

    # 2. >5x percent-encoding on non-file URIs fails closed with invalid_uri
    assert check_path("notes://app/%25252525252563orp/a.md", opts).reason == "invalid_uri"
    assert (
        check_path(
            "notes://app/%2525252525252e%2525252525252e%2525252525252f.env", opts
        ).reason
        == "invalid_uri"
    )

    # 3. Raw backslashes in file: URI rejected on POSIX
    if os.name != "nt":
        assert check_path(f"file://{root}/..\\..\\etc\\passwd", opts).reason == "invalid_uri"

    # 4. Opaque non-file schemes (without / after :) caught while Windows drives stay FS paths
    assert check_path("notes:corp/a.md", opts).reason == "excluded_project"
    assert check_path("notes:.env", opts).reason == "denied_glob"
    assert check_path(r"C:\Users\alice\.env", base_dir=root).reason == "denied_glob"


def test_b3_nb5_nb6_inspect_value_paths_objects_pathlike_and_secret_key_redaction(
    sandbox: dict[str, Path],
) -> None:
    root = str(sandbox["allow_root"])
    opts = {"allow_roots": [root], "exclude_projects": ["corp"], "base_dir": root}

    @dataclass
    class PathArg:
        path: str

    @dataclass(frozen=True)
    class FrozenPathArg:
        file_path: str

    class SlottedPathArg:
        __slots__ = ("target",)

        def __init__(self, target: str) -> None:
            self.target = target

    class ThrowingGetAttrPathArg:
        def __init__(self, path: str) -> None:
            self.path = path

        @property
        def broken(self) -> str:
            raise RuntimeError("boom")

        def __getattr__(self, name: str) -> str:
            raise RuntimeError(f"boom {name}")

    class PydanticLikeArg:
        def model_dump(self) -> dict[str, str]:
            return {"resourceUri": "notes://corp/secret.md"}

    # B-3: Custom objects, dataclasses, MappingProxyType, UserDict, UserList
    assert inspect_value_paths({"arg": PathArg("/etc/passwd")}, opts)
    assert inspect_value_paths({"arg": FrozenPathArg(f"{root}/.env")}, opts)
    assert inspect_value_paths({"arg": SlottedPathArg("/etc/passwd")}, opts)
    assert inspect_value_paths({"arg": ThrowingGetAttrPathArg("/etc/passwd")}, opts)
    assert inspect_value_paths({"arg": PydanticLikeArg()}, opts)
    assert inspect_value_paths(MappingProxyType({"path": "/etc/passwd"}), opts)
    assert inspect_value_paths(UserDict({"path": "/etc/passwd"}), opts)
    assert inspect_value_paths(UserList([PathArg("/etc/passwd")]), opts)

    # NB-6: os.PathLike inspected unconditionally regardless of key name
    pathlike_findings = inspect_value_paths({"x": Path("/etc/passwd")}, opts)
    assert len(pathlike_findings) == 1
    assert pathlike_findings[0].field_path == "x"
    assert pathlike_findings[0].reason == "outside_allow_roots"

    # NB-5: Raw secrets in dict keys must be redacted in PathViolationFinding.field_path
    fake_openai = "".join(["sk-pr", "oj-TESTONLY_PathKeyNeverLeak_0123456789abcdef"])
    key_findings = inspect_value_paths({f"{fake_openai}_path": "/etc/passwd"}, opts)
    assert len(key_findings) == 1
    assert fake_openai not in key_findings[0].field_path
    assert "[REDACTED:openai_api_key_scoped]" in key_findings[0].field_path


def test_n5_windows_case_normalization_in_is_inside_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with monkeypatch.context() as mp:
        mp.setattr(os, "name", "nt")
        mp.setattr(os, "sep", "\\")
        mp.setattr(os.path, "normcase", lambda p: p.replace("/", "\\").lower())

        assert _is_inside_root(r"c:\App\src\file.py", r"C:\app") is True
        assert _is_inside_root(r"c:\App", r"C:\app") is True
        assert _is_inside_root(r"c:\App-other\file.py", r"C:\app") is False


def test_r2_opaque_colon_paths_enforce_allow_roots_and_symlinks(
    sandbox: dict[str, Path],
) -> None:
    root = sandbox["allow_root"]
    outside = sandbox["outside_dir"]
    (outside / "secret.txt").write_text("TOP SECRET\n", encoding="utf-8")
    (root / "foo:bar").mkdir(parents=True, exist_ok=True)
    os.symlink(outside, root / "ab:cd")

    opts = {
        "allow_roots": [str(root)],
        "exclude_projects": ["corp"],
        "base_dir": str(root),
    }

    # Colon-containing relative traversal & symlink escape MUST fail closed
    res_trav = check_path("foo:bar/../../outside/secret.txt", opts)
    assert res_trav.allowed is False
    assert res_trav.reason == "outside_allow_roots"

    res_sym = check_path("ab:cd/secret.txt", opts)
    assert res_sym.allowed is False
    assert res_sym.reason == "outside_allow_roots"

    res_opaque_trav = check_path("notes:../../etc/passwd", opts)
    assert res_opaque_trav.allowed is False
    assert res_opaque_trav.reason == "outside_allow_roots"

    res_enc = check_path("foo%3Abar%2F..%2F..%2Fetc%2Fpasswd", opts)
    assert res_enc.allowed is False
    assert res_enc.reason == "outside_allow_roots"

    # NB-2 opaque scheme checks remain closed
    assert check_path("notes:corp/a.md", opts).reason == "excluded_project"
    assert check_path("notes:.env", opts).reason == "denied_glob"

    # Benign opaque colon paths inside allow_roots and hierarchical :// URIs pass
    assert check_path("notes:clean.md", opts).allowed is True
    assert check_path("notes:/app/readme.md?v=1", opts).allowed is True
    assert check_path("notes://app/readme.md", opts).allowed is True
    assert check_path("https://example.com/docs/guide", opts).allowed is True


def test_r5_and_r7_mangled_slots_namedtuple_pydantic_slots_and_symlink_base_dir(
    sandbox: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from typing import NamedTuple

    root = sandbox["allow_root"]
    outside = sandbox["outside_dir"]
    opts = {"allow_roots": [str(root)], "base_dir": str(root)}

    # R-5: Name-mangled private __slots__ inspected by inspect_value_paths
    class MangledPathBox:
        __slots__ = ("__path",)

        def __init__(self, p: str) -> None:
            self.__path = p

    mangled_findings = inspect_value_paths(MangledPathBox("/etc/passwd"), opts)
    assert len(mangled_findings) == 1
    assert mangled_findings[0].reason == "outside_allow_roots"

    # R-1: Pydantic v2 4-slot layout (__pydantic_extra__ & __pydantic_private__)
    class SimulatedPydPathObj:
        __slots__ = (
            "__dict__",
            "__pydantic_fields_set__",
            "__pydantic_extra__",
            "__pydantic_private__",
        )

        def __init__(self) -> None:
            object.__setattr__(self, "label", "ok")
            object.__setattr__(self, "__pydantic_fields_set__", {"label", "extra_path"})
            object.__setattr__(self, "__pydantic_extra__", {"extra_path": "/etc/passwd"})
            object.__setattr__(
                self, "__pydantic_private__", {"_priv_path": str(root / ".env")}
            )

    pyd_findings = inspect_value_paths(SimulatedPydPathObj(), opts)
    pyd_reasons = {f.reason for f in pyd_findings}
    assert {"outside_allow_roots", "denied_glob"}.issubset(pyd_reasons)

    # R-7: NamedTuple fields walked as named attributes (respecting max_depth)
    class FileReq(NamedTuple):
        path: str
        note: str = "safe"

    nt_findings = inspect_value_paths(FileReq("/etc/passwd"), opts)
    assert len(nt_findings) == 1
    assert nt_findings[0].field_path == "path"
    assert nt_findings[0].reason == "outside_allow_roots"

    # Nested NamedTuple respects max_depth
    deep_nt: object = FileReq("/etc/passwd")
    for _ in range(10):
        deep_nt = {"child": deep_nt}
    nt_depth_findings = inspect_value_paths(deep_nt, {**opts, "max_depth": 4})
    assert any(f.reason == "max_depth_exceeded" for f in nt_depth_findings)

    # R-7: Symlinked base_dir with `<symlink>/..` resolved left-to-right (abs & rel)
    outside_sub = outside / "sub"
    outside_sub.mkdir(parents=True, exist_ok=True)
    (outside / "secret.txt").write_text("TOP SECRET\n", encoding="utf-8")
    os.symlink(outside_sub, root / "base_sublink")

    res_abs_base = check_path(
        "secret.txt",
        allow_roots=[str(root)],
        base_dir=str(root / "base_sublink" / ".."),
    )
    assert res_abs_base.allowed is False
    assert res_abs_base.reason == "outside_allow_roots"

    with monkeypatch.context() as mp:
        mp.chdir(root)
        res_rel_base = check_path(
            "secret.txt",
            allow_roots=[str(root)],
            base_dir=os.path.join("base_sublink", ".."),
        )
        assert res_rel_base.allowed is False
        assert res_rel_base.reason == "outside_allow_roots"


def test_p0_3_and_p2_7_file_uri_double_encoding_overlong_utf8_nfkc_and_length(
    sandbox: dict[str, Path],
) -> None:
    root = str(sandbox["allow_root"])
    opts = {"allow_roots": [root], "exclude_projects": ["corp"], "base_dir": root}

    # file: URI NEVER skips Step 3b encoded-traversal checks
    assert check_path(f"file://{root}/%252e%252e%252f.env", opts).allowed is False

    # Overlong UTF-8, 16-bit %uXXXX escapes, malformed %%2727
    for bad_enc in [
        f"{root}/%c0%af.env",
        f"{root}/%e0%80%af.env",
        f"{root}/%u002e%u002e%u2215.env",
        f"{root}/%u002e%u002e%u2216secret.txt",
        f"{root}/%%2727",
    ]:
        res = check_path(bad_enc, opts)
        assert res.allowed is False, f"Expected {bad_enc} blocked"
        assert res.reason == "invalid_uri"

    # Encoded traversal fails closed even when decoded target stays inside allow_root
    enc_inside = check_path("src/%2e%2e%2fsrc/app.py", opts)
    assert enc_inside.allowed is False
    assert enc_inside.reason == "invalid_uri"

    # POSIX backslash traversal (double-encoded and raw)
    assert check_path("%252e%252e%255coutside%255csecret.txt", opts).allowed is False
    assert check_path("..\\outside\\passwd.txt", opts).allowed is False

    # Unicode NFKC/NFKD compatibility spoofs blocked, benign Unicode allowed
    for spoof in [
        f"{root}/\uff0e\uff0e\uff0foutside/passwd.txt",
        f"{root}/\uff3c\uff3coutside\uff3cpasswd.txt",
        f"{root}/\u2025/outside/passwd.txt",
        f"{root}/file\uff1cscript\uff1e.txt",
        f"{root}/\uff0eenv",
    ]:
        assert check_path(spoof, opts).allowed is False, f"Expected {spoof} blocked"
    assert check_path(f"{root}/caf\u00e9.txt", opts).allowed is True

    # F-05: Benign plain filesystem path containing literal `%` + hex-starting word stays allowed
    assert check_path(f"{root}/cpu_90%capacity.txt", opts).allowed is True

    # P2-7: Path length bounds (raw and post-NFKC U+FDFA x18 expansion)
    nfkc_expand = f"{root}/" + ("\ufdfa" * 20)
    assert len(nfkc_expand) < 256
    len_res = check_path(nfkc_expand, {**opts, "max_path_length": 256})
    assert len_res.allowed is False
    assert len_res.reason == "path_too_long"

    default_expand = f"{root}/" + ("\ufdfa" * 250)
    assert len(default_expand) < 4096
    default_res = check_path(default_expand, opts)
    assert default_res.allowed is False
    assert default_res.reason == "path_too_long"
