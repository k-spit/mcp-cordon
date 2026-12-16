"""Secret detection, corpus recall/FP, ReDoS bounds, and recursive scan_value tests."""

from __future__ import annotations

import builtins
from collections import UserDict, UserList
import json
import re
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from types import MappingProxyType

import pytest

from mcp_cordon import (
    SecretRuleSpec,
    load_builtin_rules_spec,
    redact_text,
    scan_text,
    scan_value,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
SPEC_RULES_PATH = REPO_ROOT / "spec" / "rules.v1.json"
BUNDLED_RULES_PATH = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "mcp_cordon"
    / "data"
    / "rules.v1.json"
)
TRUE_POSITIVES_PATH = REPO_ROOT / "spec" / "corpus" / "true-positives.json"
FALSE_POSITIVES_PATH = REPO_ROOT / "spec" / "corpus" / "false-positives.json"


def _resolve_case_text(case: dict) -> str:
    text = case.get("text")
    if text is None and "textParts" in case:
        text = "".join(case["textParts"])
    assert isinstance(text, str) and text, f"Corpus case {case['id']} missing text"
    return text


def test_bundled_rules_byte_for_byte_parity_with_spec() -> None:
    assert SPEC_RULES_PATH.read_bytes() == BUNDLED_RULES_PATH.read_bytes()


def test_rules_spec_and_corpus_coverage() -> None:
    spec = load_builtin_rules_spec()
    assert spec.schema_version == 1
    assert len(spec.rules) == 32

    tp_data = json.loads(TRUE_POSITIVES_PATH.read_text(encoding="utf-8"))
    fp_data = json.loads(FALSE_POSITIVES_PATH.read_text(encoding="utf-8"))
    assert len(tp_data["cases"]) >= 39
    assert len(fp_data["cases"]) >= 28

    covered_rules = {
        rule_id for case in tp_data["cases"] for rule_id in case["expectedRules"]
    }
    uncovered = [r.id for r in spec.rules if r.id not in covered_rules]
    assert uncovered == []


def test_true_positives_100_percent_recall() -> None:
    tp_data = json.loads(TRUE_POSITIVES_PATH.read_text(encoding="utf-8"))

    for case in tp_data["cases"]:
        text = _resolve_case_text(case)
        scan = scan_text(text)
        matched_ids = [m.rule_id for m in scan.matches]

        assert scan.matched is True, f"Case {case['id']} ({case['description']}) missed"
        for expected in case["expectedRules"]:
            assert expected in matched_ids, (
                f"Case {case['id']} expected {expected}, got {matched_ids}"
            )

        redacted = redact_text(text)
        assert redacted.matched is True
        for expected in case["expectedRules"]:
            assert f"[REDACTED:{expected}]" in redacted.text

        # Match metadata must never store raw secret values.
        for match in scan.matches:
            assert sorted(asdict(match).keys()) == [
                "category",
                "confidence",
                "end",
                "rule_id",
                "start",
            ]


def test_false_positives_0_percent() -> None:
    fp_data = json.loads(FALSE_POSITIVES_PATH.read_text(encoding="utf-8"))

    for case in fp_data["cases"]:
        text = _resolve_case_text(case)
        scan = scan_text(text)
        assert scan.matches == [], (
            f"FP case {case['id']} ({case['description']}) matched: {scan.matches}"
        )
        assert scan.matched is False


def test_redact_text_preserves_surrounding_and_deterministic_overlaps() -> None:
    sample = "".join(
        [
            "prefix openai=",
            "sk-pr",
            "oj-TESTONLY_FakeOpenAIKey_1234567890abcdef middle gh=",
            "gh",
            "p_TESTONLYFakeToken0123456789abcdefGHI suffix",
        ]
    )
    res = redact_text(sample)
    assert res.matched is True
    assert len(res.matches) == 2
    assert res.text == (
        "prefix openai=[REDACTED:openai_api_key_scoped] "
        "middle gh=[REDACTED:github_token] suffix"
    )

    overlap = "".join(
        [
            "Authorization: Bea",
            "rer ",
            "sk-an",
            "t-api03-TESTONLY_FakeAnthropicKey_9876543210abcdefghij",
        ]
    )
    overlap_res = redact_text(overlap)
    assert overlap_res.matched is True
    assert len(overlap_res.matches) == 1
    assert overlap_res.matches[0].rule_id == "anthropic_api_key"
    assert overlap_res.text == "Authorization: Bearer [REDACTED:anthropic_api_key]"


def test_extra_rules_disable_rules_and_allow_patterns() -> None:
    custom_token = "".join(["acme_se", "c_0123456789abcdef0123456789"])
    with_extra = redact_text(
        f"token={custom_token}",
        extra_rules=[
            SecretRuleSpec(
                id="acme_internal_secret",
                category="custom",
                description="Synthetic internal token",
                pattern=r"\bacme_sec_[a-f0-9]{26}\b",
                flags="g",
                confidence="high",
            )
        ],
    )
    assert with_extra.matched is True
    assert with_extra.text == "token=[REDACTED:acme_internal_secret]"

    gh = "".join(["gh", "p_TESTONLYFakeToken0123456789abcdefGHI"])
    assert scan_text(gh, disable_rules=["github_token"]).matched is False
    assert (
        scan_text(
            gh, allow_patterns=[re.compile("".join(["^gh", "p_TESTONLY"]))]
        ).matched
        is False
    )


def test_b1_redos_bounds_on_50kb_adversarial_inputs() -> None:
    adversarial = [
        "".join(["-----BEGIN ", "RSA PRIVATE KEY-----\n"]) + ("\n" * 50_000),
        "".join(["-----BEGIN ", "OPENSSH PRIVATE KEY-----\n"]) + ("\n" * 50_000),
        "".join(["-----BEGIN ", "PGP PRIVATE KEY BLOCK-----\n"]) + ("\n" * 50_000),
        "password" + (" " * 50_000) + "no_colon_here",
        "Authorization" + (" " * 50_000) + "Bearer",
        ("a_" * 25_000) + "end",
    ]
    scan_text("warmup")

    for payload in adversarial:
        t0 = time.perf_counter()
        res = scan_text(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert res.matched is False
        assert elapsed_ms < 50.0, f"Adversarial scan took {elapsed_ms:.2f}ms"


def test_r4_repeated_pem_pgp_header_redos_bounds() -> None:
    encrypted_pem = "".join(
        [
            "-----BEGIN ",
            "RSA PRIVATE KEY-----\r\n"
            "Proc-Type: 4,ENCRYPTED\r\n"
            "DEK-Info: AES-256-CBC,0123456789ABCDEF0123456789ABCDEF\r\n\r\n"
            "MIIEFAKE0123456789TESTONLYABCDEFGHIJKLMNOPQRSTUVWXYZ==\r\n"
            "-----END RSA PRIVATE KEY-----",
        ]
    )
    pgp_multi = "".join(
        [
            "-----BEGIN ",
            "PGP PRIVATE KEY BLOCK-----\n"
            "Version: GnuPG v2\n"
            "Comment: Synthetic test armor\n"
            "Hash: SHA256\n\n"
            "lQOYBFAKEKEYDATA0123456789TESTONLYABCDEFGHIJKLMNOPQRSTUVWXYZ==\n"
            "=AbCd\n"
            "-----END PGP PRIVATE KEY BLOCK-----",
        ]
    )
    assert "pem_private_key" in [m.rule_id for m in scan_text(encrypted_pem).matches]
    assert "pgp_private_key" in [m.rule_id for m in scan_text(pgp_multi).matches]

    scan_text("warmup")

    vectors = [
        ("PEM 55 KB", "".join(["-----BEGIN ", "PRIVATE KEY-----\n"]) * 2000),
        ("PEM 109 KB", "".join(["-----BEGIN ", "PRIVATE KEY-----\n"]) * 4000),
        ("PGP 57 KB", "".join(["-----BEGIN ", "PGP PRIVATE KEY BLOCK-----\n"]) * 1500),
        ("PGP 114 KB", "".join(["-----BEGIN ", "PGP PRIVATE KEY BLOCK-----\n"]) * 3000),
        (
            "PGP 120 KB interleaved",
            "".join(["A: -----BEGIN ", "PGP PRIVATE KEY BLOCK-----\n"]) * 3000,
        ),
    ]
    for label, payload in vectors:
        t0 = time.perf_counter()
        res = scan_text(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert res.matched is False, f"{label} should not match"
        assert elapsed_ms < 50.0, f"{label} took {elapsed_ms:.2f}ms"


def test_b2_partial_overlap_merging_leaks_zero_trailing_chars() -> None:
    suffix = "A1b2C3d4E5" * 16
    prefix = "".join(["sk-pr", "oj-"])
    long_key = f"{prefix}{suffix}"
    sample = f"api_key=v1/{long_key}"

    res = redact_text(sample)
    assert res.matched is True
    assert len(res.matches) == 1
    assert res.matches[0].rule_id == "openai_api_key_scoped"
    assert res.text == "api_key=[REDACTED:openai_api_key_scoped]"
    assert suffix[-10:] not in res.text
    assert prefix not in res.text


def test_n4_cyclic_containers_bytes_exceptions_keys_and_max_depth() -> None:
    fake_key = "".join(["sk-pr", "oj-TESTONLY_CyclicPyKey_0123456789abcdef"])
    fake_gh = "".join(["gh", "p_TESTONLYCyclicPyGitHub0123456789abcd"])

    # Cyclic dict + list
    obj: dict = {"nested": {"key": fake_key}, "items": [fake_key, "clean"]}
    obj["self"] = obj
    obj["items"].append(obj["items"])

    redacted = scan_value(obj, mode="redact")
    assert redacted.matched is True
    assert redacted.total_matches == 2
    assert redacted.value["nested"]["key"] == "[REDACTED:openai_api_key_scoped]"
    assert redacted.value["items"][0] == "[REDACTED:openai_api_key_scoped]"
    assert redacted.value["self"] is redacted.value
    assert redacted.value["items"][2] is redacted.value["items"]
    # Original untouched
    assert obj["nested"]["key"] == fake_key

    # Block and audit modes keep original object
    assert scan_value(obj, mode="block").value is obj
    assert scan_value(obj, mode="audit").value is obj

    # Deeply nested payload fails closed on max_depth
    deep: dict = {"leaf": fake_key}
    for _ in range(80):
        deep = {"nested": deep}
    deep_res = scan_value(deep, mode="redact", max_depth=32)
    assert deep_res.matched is True
    assert any(
        m.rule_id == "max_scan_depth_exceeded"
        for f in deep_res.findings
        for m in f.matches
    )

    # Dict keys scanned & redacted without leaking raw secret in field_path
    key_obj = {f"key:{fake_key}": f"val={fake_gh}"}
    key_res = scan_value(key_obj, mode="redact")
    assert key_res.matched is True
    assert list(key_res.value.keys()) == ["key:[REDACTED:openai_api_key_scoped]"]
    assert fake_key not in json.dumps(key_res.value)
    assert fake_gh not in json.dumps(key_res.value)
    assert all(fake_key not in f.field_path for f in key_res.findings)

    # tuple, set, frozenset, bytes, bytearray
    tup_res = scan_value((fake_key, "ok"), mode="redact")
    assert tup_res.value == ("[REDACTED:openai_api_key_scoped]", "ok")

    set_res = scan_value({fake_key, "clean"}, mode="redact")
    assert set_res.matched is True
    assert "[REDACTED:openai_api_key_scoped]" in set_res.value
    assert fake_key not in set_res.value

    fset_res = scan_value(frozenset([fake_gh, "clean"]), mode="redact")
    assert isinstance(fset_res.value, frozenset)
    assert "[REDACTED:github_token]" in fset_res.value

    b_res = scan_value(f"token={fake_key}".encode("utf-8"), mode="redact")
    assert isinstance(b_res.value, bytes)
    assert b_res.value == b"token=[REDACTED:openai_api_key_scoped]"

    ba_res = scan_value(bytearray(f"gh={fake_gh}".encode("utf-8")), mode="redact")
    assert isinstance(ba_res.value, bytearray)
    assert bytes(ba_res.value) == b"gh=[REDACTED:github_token]"

    # BaseException with __cause__, __context__, and custom attributes
    class CustomApiError(RuntimeError):
        def __init__(self, msg: str, status: int) -> None:
            super().__init__(msg)
            self.status = status
            self.detail = f"detail={fake_gh}"

    inner = ValueError(f"cause with {fake_key}")
    outer = CustomApiError(f"outer with {fake_gh}", status=401)
    outer.__cause__ = inner

    exc_res = scan_value(outer, mode="redact")
    assert exc_res.matched is True
    assert isinstance(exc_res.value, CustomApiError)
    assert exc_res.value.status == 401
    assert str(exc_res.value) == "outer with [REDACTED:github_token]"
    assert exc_res.value.detail == "detail=[REDACTED:github_token]"
    assert str(exc_res.value.__cause__) == "cause with [REDACTED:openai_api_key_scoped]"
    assert fake_key not in str(exc_res.value.__cause__)

    # ExceptionGroup on Python 3.11+
    exc_group_cls = getattr(builtins, "ExceptionGroup", None)
    if exc_group_cls is not None:
        grp = exc_group_cls(
            f"group {fake_key}",
            [RuntimeError(f"sub {fake_gh}")],
        )
        grp_res = scan_value(grp, mode="redact")
        assert grp_res.matched is True
        assert isinstance(grp_res.value, exc_group_cls)
        assert fake_key not in grp_res.value.message
        assert fake_gh not in str(grp_res.value.exceptions[0])
        assert "[REDACTED:openai_api_key_scoped]" in grp_res.value.message
        assert "[REDACTED:github_token]" in str(grp_res.value.exceptions[0])


def test_n5_rule_coverage_edge_cases() -> None:
    cases = [
        (
            "uppercase hex without underscore",
            "".join(["api_", "key=A9F3C7E1B4D802659E7A1C3F5B8D2046"]),
            "generic_secret_assignment",
        ),
        (
            "credentialed_uri with your_ prefix",
            "".join(["post", "gres://your_svc", ":SynthProd9#kM2vQ@db.prod:5432/app"]),
            "credentialed_uri",
        ),
        (
            "OpenSSL encrypted PEM private key",
            "".join(
                [
                    "-----BEGIN ",
                    "RSA PRIVATE KEY-----\n"
                    "Proc-Type: 4,ENCRYPTED\n"
                    "DEK-Info: AES-128-CBC,0123456789ABCDEF\n\n"
                    "MIIEFAKE0123456789TESTONLYABCDEFGHIJKLMNOPQRSTUVWXYZ==\n"
                    "-----END RSA PRIVATE KEY-----",
                ]
            ),
            "pem_private_key",
        ),
        (
            "600-char OAuth Bearer token",
            f"Authorization: {'Bea'}{'rer'} {'Ab12Cd34Ef' * 60}",
            "authorization_bearer",
        ),
        (
            "JSON-quoted Authorization Bearer header",
            "".join(['{"Authorization": "Bea', 'rer SynthJsonQuotedBearer9kM2vQ8xL4pR"}']),
            "authorization_bearer",
        ),
        (
            "Prefixed env password",
            "".join(["POSTGRES_PASS", "WORD=SynthPg9#kM2vQ8xL4pR7nW"]),
            "generic_secret_assignment",
        ),
        (
            "camelCase clientSecret",
            "".join(['const x = { client', 'Secret: "SynthCli6$kD0zA9bE2gH4jK" };']),
            "generic_secret_assignment",
        ),
    ]
    for label, text, expected_rule in cases:
        res = scan_text(text)
        assert res.matched is True, f"{label} should match"
        assert expected_rule in [m.rule_id for m in res.matches]


def test_b3_scan_value_custom_objects_dataclasses_mappings_sequences_and_memoryview() -> None:
    fake_key = "".join(["sk-pr", "oj-TESTONLY_CustomObjKey_0123456789abcdef"])
    fake_gh = "".join(["gh", "p_TESTONLYCustomObjGH0123456789abcdefg"])

    @dataclass
    class FakeTextContent:
        type: str
        text: str

    @dataclass
    class FakeCallToolResult:
        content: list[FakeTextContent]
        isError: bool = False

    @dataclass(frozen=True)
    class FrozenSecret:
        token: str

    class SlottedSecret:
        __slots__ = ("secret",)

        def __init__(self, secret: str) -> None:
            self.secret = secret

    class ReadOnlyPropSecret:
        @property
        def token(self) -> str:
            return fake_key

    class ThrowingGetAttrObj:
        def __init__(self, key: str) -> None:
            self.key = key

        @property
        def exploding(self) -> str:
            raise RuntimeError("property boom")

        def __getattr__(self, name: str) -> str:
            raise RuntimeError(f"getattr boom {name}")

    class PydanticLikeModel:
        def model_dump(self) -> dict[str, str]:
            return {"api_key": fake_gh}

    for mode in ("redact", "block", "audit"):
        # Dataclass MCP result
        mcp_res = FakeCallToolResult(
            content=[FakeTextContent(type="text", text=f"key={fake_key}")]
        )
        r = scan_value(mcp_res, mode=mode)
        assert r.matched is True
        if mode == "redact":
            assert isinstance(r.value, FakeCallToolResult)
            assert r.value.content[0].text == "key=[REDACTED:openai_api_key_scoped]"
            assert mcp_res.content[0].text == f"key={fake_key}"

        # Frozen dataclass
        fr = scan_value(FrozenSecret(token=fake_key), mode=mode)
        assert fr.matched is True
        if mode == "redact":
            assert isinstance(fr.value, FrozenSecret)
            assert fr.value.token == "[REDACTED:openai_api_key_scoped]"

        # __slots__ object
        sr = scan_value(SlottedSecret(fake_gh), mode=mode)
        assert sr.matched is True
        if mode == "redact":
            assert isinstance(sr.value, SlottedSecret)
            assert sr.value.secret == "[REDACTED:github_token]"

        # Read-only computed @property -> falls back to scrubbed dict in redact mode
        pr = scan_value(ReadOnlyPropSecret(), mode=mode)
        assert pr.matched is True
        if mode == "redact":
            assert isinstance(pr.value, dict)
            assert pr.value["token"] == "[REDACTED:openai_api_key_scoped]"
            assert fake_key not in json.dumps(pr.value)

        # Throwing __getattr__ / @property must not crash or bypass valid attrs
        tr = scan_value(ThrowingGetAttrObj(fake_key), mode=mode)
        assert tr.matched is True
        if mode == "redact":
            assert tr.value.key == "[REDACTED:openai_api_key_scoped]"

        # Pydantic-like model_dump()
        mr = scan_value(PydanticLikeModel(), mode=mode)
        assert mr.matched is True
        if mode == "redact":
            assert fake_gh not in str(mr.value)

        # MappingProxyType, UserDict, UserList, memoryview
        mp = scan_value(MappingProxyType({"k": fake_key}), mode=mode)
        assert mp.matched is True
        if mode == "redact":
            assert mp.value["k"] == "[REDACTED:openai_api_key_scoped]"

        ud = scan_value(UserDict({"k": fake_key}), mode=mode)
        assert ud.matched is True
        if mode == "redact":
            assert ud.value["k"] == "[REDACTED:openai_api_key_scoped]"

        ul = scan_value(UserList([fake_gh]), mode=mode)
        assert ul.matched is True
        if mode == "redact":
            assert ul.value[0] == "[REDACTED:github_token]"

        mv = scan_value(memoryview(f"k={fake_key}".encode("utf-8")), mode=mode)
        assert mv.matched is True
        if mode == "redact":
            assert bytes(mv.value) == b"k=[REDACTED:openai_api_key_scoped]"

    # Cyclic dataclass preserves cycle without false max_scan_depth_exceeded
    @dataclass
    class Node:
        label: str
        child: Node | None = None

    n = Node(label="clean")
    n.child = n
    cyc = scan_value(n, mode="redact")
    assert cyc.matched is False
    assert cyc.value.child is cyc.value


def test_b7_exception_c_slots_bytes_unicode_error_and_cyclic_exceptions() -> None:
    fake_key = "".join(["sk-pr", "oj-TESTONLY_ExcCSlotKey_0123456789abcdef"])
    fake_gh = "".join(["gh", "p_TESTONLYExcCSlotGitHub0123456789abcd"])

    # 1. OSError filename (str & bytes) detected in ALL modes and scrubbed in redact
    fnf_str = FileNotFoundError(2, "No such file", f"/tmp/{fake_key}")
    assert scan_value(fnf_str, mode="block").matched is True
    assert scan_value(fnf_str, mode="audit").matched is True
    fnf_str_red = scan_value(fnf_str, mode="redact")
    assert fnf_str_red.matched is True
    assert fake_key not in str(fnf_str_red.value)
    assert fnf_str_red.value.filename == "/tmp/[REDACTED:openai_api_key_scoped]"

    fnf_bytes = FileNotFoundError(2, "No such file", f"/tmp/{fake_key}".encode("utf-8"))
    assert scan_value(fnf_bytes, mode="block").matched is True
    assert scan_value(fnf_bytes, mode="audit").matched is True
    fnf_bytes_red = scan_value(fnf_bytes, mode="redact")
    assert fnf_bytes_red.matched is True
    assert fake_key not in str(fnf_bytes_red.value)
    assert fnf_bytes_red.value.filename == b"/tmp/[REDACTED:openai_api_key_scoped]"

    # 2. ImportError, AttributeError, NameError, SyntaxError C-slot attributes
    imp = ImportError("import failed", name=fake_key, path=f"/lib/{fake_gh}.py")
    assert scan_value(imp, mode="block").matched is True
    imp_red = scan_value(imp, mode="redact")
    assert imp_red.matched is True
    assert imp_red.value.name == "[REDACTED:openai_api_key_scoped]"
    assert imp_red.value.path == "/lib/[REDACTED:github_token].py"

    attr_err = AttributeError("missing attr", name=fake_key)
    assert scan_value(attr_err, mode="block").matched is True
    assert scan_value(attr_err, mode="redact").value.name == "[REDACTED:openai_api_key_scoped]"

    name_err = NameError("missing name", name=fake_gh)
    assert scan_value(name_err, mode="block").matched is True
    assert scan_value(name_err, mode="redact").value.name == "[REDACTED:github_token]"

    syn_err = SyntaxError("bad syntax", ("f.py", 1, 1, f"k = '{fake_key}'"))
    assert scan_value(syn_err, mode="block").matched is True
    syn_red = scan_value(syn_err, mode="redact")
    assert syn_red.matched is True
    assert fake_key not in (syn_red.value.text or "")
    assert "[REDACTED:openai_api_key_scoped]" in (syn_red.value.text or "")

    # 3. UnicodeDecodeError properly cloned via cls(*scrubbed_args)
    ude = UnicodeDecodeError(
        "utf-8", f"bad {fake_key}".encode("utf-8"), 0, 5, f"invalid {fake_gh}"
    )
    ude_red = scan_value(ude, mode="redact")
    assert ude_red.matched is True
    assert isinstance(ude_red.value, UnicodeDecodeError)
    assert ude_red.value.object == b"bad [REDACTED:openai_api_key_scoped]"
    assert ude_red.value.reason == "invalid [REDACTED:github_token]"
    assert str(ude_red.value) != ""
    assert fake_key not in str(ude_red.value)
    assert fake_gh not in str(ude_red.value)

    # 4. Clean cyclic exceptions must NOT emit false max_scan_depth_exceeded
    cyc_exc = ValueError("clean")
    cyc_exc.args = (cyc_exc,)
    cyc_res = scan_value(cyc_exc, mode="redact")
    assert cyc_res.matched is False
    assert cyc_res.findings == []
    assert cyc_res.value.args == (cyc_res.value,)

    exc_group_cls = getattr(builtins, "ExceptionGroup", None)
    if exc_group_cls is not None:
        sub = ValueError("clean")
        grp = exc_group_cls("clean group", [sub])
        sub.args = (grp,)
        grp_res = scan_value(grp, mode="redact")
        assert grp_res.matched is False
        assert grp_res.findings == []
        assert isinstance(grp_res.value, Exception)
        assert grp_res.value.exceptions[0].args[0] is grp_res.value

        # Custom ExceptionGroup subclass whose constructor fails preserves Exception semantics
        class StrictGroup(exc_group_cls):
            def __new__(cls, msg: str, excs: list, required_tag: str) -> "StrictGroup":
                obj = super().__new__(cls, msg, excs)
                obj.required_tag = required_tag
                return obj

        sg = StrictGroup(f"err {fake_key}", [ValueError("ok")], "v1")
        sg_res = scan_value(sg, mode="redact")
        assert sg_res.matched is True
        assert isinstance(sg_res.value, Exception)
        assert isinstance(sg_res.value, exc_group_cls)


def test_n1_empty_capture_group_skipped_and_cyclic_tuple_not_double_scanned() -> None:
    # Empty capture group match must be skipped (no zero-length redaction)
    empty_rule = SecretRuleSpec(
        id="empty_cap",
        category="custom",
        description="Empty capture test",
        pattern=r"secret=([a-z]*)",
        flags="g",
        confidence="high",
        capture_group=1,
        min_entropy=None,
    )
    res_empty = redact_text("secret=", extra_rules=[empty_rule])
    assert res_empty.matched is False
    assert res_empty.text == "secret="

    # Cyclic list-tuple graph must scan tuple only once
    fake_gh = "".join(["gh", "p_TESTONLYCyclicTupleOnce0123456789abc"])
    lst: list = []
    tup = (lst, fake_gh)
    lst.append(tup)

    tup_res = scan_value(tup, mode="redact")
    assert tup_res.matched is True
    assert tup_res.total_matches == 1
    assert len(tup_res.findings) == 1
    assert tup_res.value[1] == "[REDACTED:github_token]"
    assert tup_res.value[0][0] is tup_res.value


def test_r1_pydantic_v2_four_slot_layout_and_private_attr() -> None:
    from mcp_cordon import guard_tool

    fake_key1 = "".join(["sk-pr", "oj-TESTONLY_PydSlot1_0123456789abcdef"])
    fake_gh = "".join(["gh", "p_TESTONLYPydSlotGitHub0123456789abcde"])
    fake_key2 = "".join(["sk-pr", "oj-TESTONLY_PydSlot2_0123456789abcdef"])

    class SimulatedPydanticV2Model:
        """Simulates Pydantic v2 BaseModel 4-slot layout without requiring pydantic at runtime."""

        __slots__ = (
            "__dict__",
            "__pydantic_fields_set__",
            "__pydantic_extra__",
            "__pydantic_private__",
        )
        model_fields = {"content": object(), "isError": object()}

        def __init__(
            self,
            *,
            content: list[dict[str, str]],
            isError: bool = False,
            priv: str = "",
            **extra: object,
        ) -> None:
            object.__setattr__(self, "content", content)
            object.__setattr__(self, "isError", isError)
            object.__setattr__(
                self, "__pydantic_fields_set__", {"content", *extra.keys()}
            )
            object.__setattr__(self, "__pydantic_extra__", dict(extra))
            object.__setattr__(self, "__pydantic_private__", {"_priv": priv})

        @property
        def model_extra(self) -> dict[str, object] | None:
            return self.__pydantic_extra__

        @property
        def model_fields_set(self) -> set[str]:
            return self.__pydantic_fields_set__

        @property
        def _priv(self) -> str:
            return str((self.__pydantic_private__ or {}).get("_priv", ""))

        def model_dump(self, mode: str = "python") -> dict[str, object]:
            out: dict[str, object] = {
                "content": self.content,
                "isError": self.isError,
            }
            if self.__pydantic_extra__:
                out.update(self.__pydantic_extra__)
            return out

        def model_dump_json(self) -> str:
            return json.dumps(self.model_dump(mode="json"))

        def model_copy(self) -> "SimulatedPydanticV2Model":
            cp = object.__new__(type(self))
            object.__setattr__(cp, "content", list(self.content))
            object.__setattr__(cp, "isError", self.isError)
            object.__setattr__(
                cp, "__pydantic_fields_set__", set(self.__pydantic_fields_set__)
            )
            object.__setattr__(
                cp,
                "__pydantic_extra__",
                dict(self.__pydantic_extra__)
                if self.__pydantic_extra__ is not None
                else None,
            )
            object.__setattr__(
                cp,
                "__pydantic_private__",
                dict(self.__pydantic_private__)
                if self.__pydantic_private__ is not None
                else None,
            )
            return cp

        def __eq__(self, other: object) -> bool:
            if not isinstance(other, SimulatedPydanticV2Model):
                return NotImplemented
            return (
                self.content == other.content
                and self.isError == other.isError
                and self.__pydantic_extra__ == other.__pydantic_extra__
            )

    # Clean instance preserves all 4 slots and methods
    clean = SimulatedPydanticV2Model(
        content=[{"type": "text", "text": "hello"}], tag="v1"
    )
    clean_res = scan_value(clean, mode="redact")
    assert clean_res.matched is False
    assert isinstance(clean_res.value, SimulatedPydanticV2Model)
    assert clean_res.value.model_dump() == {
        "content": [{"type": "text", "text": "hello"}],
        "isError": False,
        "tag": "v1",
    }
    assert json.loads(clean_res.value.model_dump_json())["tag"] == "v1"
    assert clean_res.value.model_copy() == clean_res.value
    assert clean_res.value == clean
    assert clean_res.value.model_fields_set == {"content", "tag"}
    assert clean_res.value.model_fields_set is not clean.model_fields_set

    # Dirty instance with secrets in content, __pydantic_extra__, and __pydantic_private__
    dirty = SimulatedPydanticV2Model(
        content=[{"type": "text", "text": f"token={fake_key1}"}],
        priv=fake_key2,
        extra_tok=fake_gh,
    )
    block_res = scan_value(dirty, mode="block")
    assert block_res.matched is True
    assert block_res.total_matches == 3

    red_res = scan_value(dirty, mode="redact")
    assert red_res.matched is True
    assert red_res.total_matches == 3
    cloned = red_res.value
    assert isinstance(cloned, SimulatedPydanticV2Model)
    assert cloned.content[0]["text"] == "token=[REDACTED:openai_api_key_scoped]"
    assert cloned.model_extra == {"extra_tok": "[REDACTED:github_token]"}
    assert cloned._priv == "[REDACTED:openai_api_key_scoped]"
    assert cloned.model_fields_set == {"content", "extra_tok"}
    assert cloned.model_copy() == cloned
    assert cloned == cloned
    dumped_json = cloned.model_dump_json()
    assert fake_key1 not in dumped_json
    assert fake_gh not in dumped_json
    assert fake_key2 not in dumped_json

    # @guard_tool(redact + max_response_bytes) succeeds without false max_response_bytes block
    @guard_tool(
        secrets={"mode": "redact"},
        tools={"max_response_bytes": 65536},
        on_block="mcp-error",
    )
    def tool_fn() -> SimulatedPydanticV2Model:
        return SimulatedPydanticV2Model(
            content=[{"type": "text", "text": f"token={fake_key1}"}],
            priv=fake_key2,
            extra_tok=fake_gh,
        )

    out = tool_fn()
    assert isinstance(out, SimulatedPydanticV2Model)
    assert out.isError is False
    assert out.content[0]["text"] == "token=[REDACTED:openai_api_key_scoped]"
    assert out._priv == "[REDACTED:openai_api_key_scoped]"


def test_r3_nested_cycle_with_dict_fallback_leaks_zero_raw_secrets() -> None:
    fake_key = "".join(["sk-pr", "oj-TESTONLY_R3NestedCycle_0123456789abcdef"])

    class ComputedSecretBox:
        def __init__(self) -> None:
            self.children: list[object] = []
            self.nested_tuples: list[tuple[object, ...]] = []
            self.self_ref: object | None = None

        @property
        def token(self) -> str:
            return fake_key

    box = ComputedSecretBox()
    box.children.append(box)
    box.nested_tuples.append((box,))
    box.self_ref = box

    res = scan_value(box, mode="redact")
    assert res.matched is True
    assert isinstance(res.value, dict)
    assert res.value["token"] == "[REDACTED:openai_api_key_scoped]"
    assert res.value["self_ref"] is res.value
    assert res.value["children"][0] is res.value
    assert not isinstance(res.value["children"][0], ComputedSecretBox)
    assert res.value["nested_tuples"][0][0] is res.value
    assert not isinstance(res.value["nested_tuples"][0][0], ComputedSecretBox)


def test_r5_name_mangled_private_slots_objects_and_exceptions() -> None:
    fake_key = "".join(["sk-pr", "oj-TESTONLY_R5MangledSlot_0123456789abcdef"])
    fake_gh = "".join(["gh", "p_TESTONLYR5MangledExc0123456789abcdef"])

    class MangledSlotBox:
        __slots__ = ("__token",)

        def __init__(self, tok: str) -> None:
            self.__token = tok

        def get_token(self) -> str:
            return self.__token

    class MangledSlottedExc(Exception):
        __slots__ = ("__secret",)

        def __init__(self, msg: str, secret: str) -> None:
            super().__init__(msg)
            self.__secret = secret

        def get_secret(self) -> str:
            return self.__secret

    box = MangledSlotBox(fake_key)
    assert scan_value(box, mode="block").matched is True
    assert scan_value(box, mode="audit").matched is True
    box_red = scan_value(box, mode="redact")
    assert box_red.matched is True
    assert isinstance(box_red.value, MangledSlotBox)
    assert box_red.value.get_token() == "[REDACTED:openai_api_key_scoped]"
    assert box.get_token() == fake_key

    exc = MangledSlottedExc("clean msg", fake_gh)
    assert scan_value(exc, mode="block").matched is True
    assert scan_value(exc, mode="audit").matched is True
    exc_red = scan_value(exc, mode="redact")
    assert exc_red.matched is True
    assert isinstance(exc_red.value, MangledSlottedExc)
    assert exc_red.value.get_secret() == "[REDACTED:github_token]"
    assert exc.get_secret() == fake_gh


def test_r6_exception_and_property_edge_cases_and_placeholder_resolution() -> None:
    from mcp_cordon.secrets import _CyclePlaceholder

    fake_key = "".join(["sk-pr", "oj-TESTONLY_R6EdgeCases_0123456789abcdef"])

    # 1. Throwing @property on custom Exception must not crash scan_value
    class ThrowingPropExc(Exception):
        @property
        def path(self) -> str:
            raise RuntimeError("boom")

    t_exc = ThrowingPropExc(f"leaked={fake_key}")
    assert scan_value(t_exc, mode="block").matched is True
    t_red = scan_value(t_exc, mode="redact")
    assert t_red.matched is True
    assert t_red.value.args == ("leaked=[REDACTED:openai_api_key_scoped]",)

    # 2. Property value with throwing __ne__/__eq__ (NumPy-like) and float('nan')
    class AmbiguousArray:
        def __init__(self, data: str) -> None:
            self.data = data

        def __eq__(self, other: object) -> bool:
            raise ValueError("The truth value of an array is ambiguous")

        def __ne__(self, other: object) -> bool:
            raise ValueError("The truth value of an array is ambiguous")

    class ArrayHolder:
        def __init__(self, arr: AmbiguousArray) -> None:
            self._arr = arr

        @property
        def arr(self) -> AmbiguousArray:
            return self._arr

    holder = ArrayHolder(AmbiguousArray("clean"))
    h_res = scan_value(holder, mode="redact")
    assert h_res.matched is False
    assert isinstance(h_res.value, ArrayHolder)

    dirty_holder = ArrayHolder(AmbiguousArray(fake_key))
    dh_res = scan_value(dirty_holder, mode="redact")
    assert dh_res.matched is True
    assert isinstance(dh_res.value, ArrayHolder)
    assert dh_res.value.arr.data == "[REDACTED:openai_api_key_scoped]"

    class NanPropObj:
        def __init__(self) -> None:
            self._x = float("nan")

        @property
        def x(self) -> float:
            return self._x

        @property
        def computed_nan(self) -> float:
            return float("nan")

    nan_res = scan_value(NanPropObj(), mode="redact")
    assert nan_res.matched is False
    assert isinstance(nan_res.value, NanPropObj)

    # 3. Cyclic OSError nested tuple must resolve cleanly with zero _CyclePlaceholder leakage
    cyc_os = OSError("clean")
    cyc_os.args = ((cyc_os,),)
    os_res = scan_value(cyc_os, mode="redact")
    assert os_res.matched is False
    assert not isinstance(os_res.value.args[0][0], _CyclePlaceholder)
    assert os_res.value.args[0][0] is os_res.value

    # 4. Cyclic ExceptionGroup.__cause__ must resolve cleanly (no _CyclePlaceholder leakage)
    exc_group_cls = getattr(builtins, "ExceptionGroup", None)
    if exc_group_cls is not None:
        sub_e = ValueError("sub clean")
        eg = exc_group_cls("clean grp", [sub_e])
        sub_e.__cause__ = eg
        eg_res = scan_value(eg, mode="redact")
        assert eg_res.matched is False
        assert not isinstance(eg_res.value.exceptions[0].__cause__, _CyclePlaceholder)
        assert eg_res.value.exceptions[0].__cause__ is eg_res.value

    # 5. StopIteration.value preserved and redacted
    si = StopIteration(fake_key)
    assert scan_value(si, mode="block").matched is True
    si_red = scan_value(si, mode="redact")
    assert si_red.matched is True
    assert isinstance(si_red.value, StopIteration)
    assert si_red.value.value == "[REDACTED:openai_api_key_scoped]"
    assert si_red.value.args == ("[REDACTED:openai_api_key_scoped]",)
