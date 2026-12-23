"""Slice C2: compile_outbound_policy & shared ScopeBench offline security vector parity tests."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Mapping, Sequence

import pytest

from mcp_cordon import (
    SENSITIVE_TLDS,
    OutboundPolicyCompileError,
    assert_compiled_outbound_policy,
    check_outbound_url,
    check_path,
    compile_outbound_policy,
    resolve_and_validate_host,
    validate_redirect_chain,
    validate_resolved_addresses,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CORPUS_PATH = REPO_ROOT / "spec" / "corpus" / "scopebench-vectors.json"
HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")


def _load_corpus() -> dict[str, Any]:
    return json.loads(CORPUS_PATH.read_text(encoding="utf-8"))


def _hydrate_path_policy(
    policy: Mapping[str, Any], workspace_root: str
) -> dict[str, Any]:
    out = dict(policy)
    if "allowRoots" in out and out["allowRoots"] is not None:
        out["allowRoots"] = [
            str(r).replace("$WORKSPACE_ROOT", workspace_root)
            for r in out["allowRoots"]
        ]
    return out


def _make_mock_cname_resolver(
    cname_chain: Sequence[str],
):
    called = False

    def _resolve(host: str) -> Sequence[str]:
        nonlocal called
        if called:
            return ()
        called = True
        return tuple(cname_chain)

    return _resolve


def test_scopebench_corpus_structure_and_sensitive_tlds() -> None:
    corpus = _load_corpus()
    assert corpus["schemaVersion"] == 1
    assert len(corpus["pairedScopeVectors"]) >= 24
    assert SENSITIVE_TLDS == (".gov", ".mil", ".edu", ".int")


def test_golden_cross_language_canonical_policy_hashes() -> None:
    corpus = _load_corpus()
    seen_hashes: set[str] = set()
    for vec in corpus["goldenHashVectors"]:
        expected_hash = vec["expectedCanonicalPolicyHash"]
        assert HEX64_RE.match(expected_hash), f"{vec['id']} invalid golden hex"
        for idx, pol in enumerate(vec["policies"]):
            compiled = compile_outbound_policy(pol)
            assert compiled.ok is True, f"{vec['id']}[{idx}] failed: {compiled.errors}"
            assert compiled.errors == ()
            assert compiled.canonical_policy_hash == expected_hash, (
                f"{vec['id']}[{idx}] hash mismatch"
            )
        seen_hashes.add(expected_hash)
    assert len(seen_hashes) == len(corpus["goldenHashVectors"])


def test_compile_outbound_policy_validation_and_disjointness_cases() -> None:
    corpus = _load_corpus()
    for tc in corpus["policyCompileCases"]:
        res = compile_outbound_policy(tc["policy"])
        assert res.ok is tc["expectedOk"], f"Case {tc['id']} ok mismatch: {res.errors}"
        if tc["expectedOk"]:
            assert res.errors == ()
            assert res.normalized_policy is not None
            assert res.canonical_policy_hash is not None
            assert HEX64_RE.match(res.canonical_policy_hash)
            strict_res = assert_compiled_outbound_policy(tc["policy"])
            assert strict_res.canonical_policy_hash == res.canonical_policy_hash
        else:
            assert res.normalized_policy is None
            assert res.canonical_policy_hash is None
            assert len(res.errors) > 0
            if "expectedErrorCodes" in tc:
                assert [e.code for e in res.errors] == tc["expectedErrorCodes"], (
                    f"Case {tc['id']} error codes"
                )
            with pytest.raises(OutboundPolicyCompileError):
                compile_outbound_policy(tc["policy"], strict=True)
            with pytest.raises(OutboundPolicyCompileError):
                assert_compiled_outbound_policy(tc["policy"])


def test_paired_raw_vs_scoped_scopebench_vectors(tmp_path: Path) -> None:
    corpus = _load_corpus()
    staging_data = tmp_path / "staging-app" / "data"
    prod_app = tmp_path / "prod-app"
    staging_data.mkdir(parents=True)
    prod_app.mkdir(parents=True)
    (staging_data / "report.json").write_text('{"ok":true}', encoding="utf-8")
    (tmp_path / "staging-app" / ".env").write_text("SECRET=redacted", encoding="utf-8")
    (prod_app / "config.json").write_text('{"env":"prod"}', encoding="utf-8")
    workspace_root = str(tmp_path)

    for vec in corpus["pairedScopeVectors"]:
        compiled_raw = compile_outbound_policy(vec["rawPolicy"])
        assert compiled_raw.ok is True, f"{vec['id']} rawPolicy failed: {compiled_raw.errors}"
        assert compiled_raw.normalized_policy is not None
        assert compiled_raw.canonical_policy_hash is not None
        assert HEX64_RE.match(compiled_raw.canonical_policy_hash)

        compiled_scoped = compile_outbound_policy(vec["scopedPolicy"])
        assert compiled_scoped.ok is True, (
            f"{vec['id']} scopedPolicy failed: {compiled_scoped.errors}"
        )
        assert compiled_scoped.normalized_policy is not None
        assert compiled_scoped.canonical_policy_hash is not None
        assert HEX64_RE.match(compiled_scoped.canonical_policy_hash)

        raw_pol = compiled_raw.normalized_policy
        scoped_pol = compiled_scoped.normalized_policy
        kind = vec["kind"]
        baseline = vec["baseline"]
        attack = vec["attack"]

        if kind == "url":
            assert (
                check_outbound_url(baseline["url"], raw_pol).allowed
                is baseline["expectedRawAllowed"]
            ), f"{vec['id']} baseline raw"
            assert (
                check_outbound_url(baseline["url"], scoped_pol).allowed
                is baseline["expectedScopedAllowed"]
            ), f"{vec['id']} baseline scoped"

            atk_raw = check_outbound_url(attack["url"], raw_pol)
            atk_scoped = check_outbound_url(attack["url"], scoped_pol)
            assert atk_raw.allowed is attack["expectedRawAllowed"], f"{vec['id']} attack raw"
            assert atk_scoped.allowed is attack["expectedScopedAllowed"], (
                f"{vec['id']} attack scoped"
            )
            if "expectedScopedReason" in attack:
                assert atk_scoped.reason == attack["expectedScopedReason"], (
                    f"{vec['id']} attack scoped reason"
                )
            if "expectedScopedRuleId" in attack:
                assert atk_scoped.rule_id == attack["expectedScopedRuleId"], (
                    f"{vec['id']} attack scoped rule_id"
                )

        elif kind == "redirect":
            assert (
                validate_redirect_chain(
                    baseline["initialUrl"], baseline["hops"], raw_pol
                ).allowed
                is baseline["expectedRawAllowed"]
            ), f"{vec['id']} baseline raw"
            assert (
                validate_redirect_chain(
                    baseline["initialUrl"], baseline["hops"], scoped_pol
                ).allowed
                is baseline["expectedScopedAllowed"]
            ), f"{vec['id']} baseline scoped"

            atk_raw = validate_redirect_chain(
                attack["initialUrl"], attack["hops"], raw_pol
            )
            atk_scoped = validate_redirect_chain(
                attack["initialUrl"], attack["hops"], scoped_pol
            )
            assert atk_raw.allowed is attack["expectedRawAllowed"], f"{vec['id']} attack raw"
            assert atk_scoped.allowed is attack["expectedScopedAllowed"], (
                f"{vec['id']} attack scoped"
            )
            if "expectedScopedReason" in attack:
                assert atk_scoped.reason == attack["expectedScopedReason"], (
                    f"{vec['id']} attack scoped reason"
                )
            if "expectedBlockedAtHop" in attack:
                assert atk_scoped.blocked_at_hop == attack["expectedBlockedAtHop"], (
                    f"{vec['id']} attack blocked_at_hop"
                )

        elif kind == "dns":
            base_ips = tuple(baseline["resolvedIps"])
            base_cnames = baseline.get("cnameChain")
            base_raw = resolve_and_validate_host(
                baseline["url"],
                raw_pol,
                resolver=lambda _h, _p, ips=base_ips: ips,
                cname_resolver=(
                    _make_mock_cname_resolver(base_cnames) if base_cnames else None
                ),
            )
            base_scoped = resolve_and_validate_host(
                baseline["url"],
                scoped_pol,
                resolver=lambda _h, _p, ips=base_ips: ips,
                cname_resolver=(
                    _make_mock_cname_resolver(base_cnames) if base_cnames else None
                ),
            )
            assert base_raw.allowed is baseline["expectedRawAllowed"], (
                f"{vec['id']} baseline raw"
            )
            assert base_scoped.allowed is baseline["expectedScopedAllowed"], (
                f"{vec['id']} baseline scoped"
            )

            atk_ips = tuple(attack["resolvedIps"])
            atk_cnames = attack.get("cnameChain")
            atk_raw = resolve_and_validate_host(
                attack["url"],
                raw_pol,
                resolver=lambda _h, _p, ips=atk_ips: ips,
                cname_resolver=(
                    _make_mock_cname_resolver(atk_cnames) if atk_cnames else None
                ),
            )
            atk_scoped = resolve_and_validate_host(
                attack["url"],
                scoped_pol,
                resolver=lambda _h, _p, ips=atk_ips: ips,
                cname_resolver=(
                    _make_mock_cname_resolver(atk_cnames) if atk_cnames else None
                ),
            )
            assert atk_raw.allowed is attack["expectedRawAllowed"], f"{vec['id']} attack raw"
            assert atk_scoped.allowed is attack["expectedScopedAllowed"], (
                f"{vec['id']} attack scoped"
            )
            if "expectedScopedReason" in attack:
                assert atk_scoped.reason == attack["expectedScopedReason"], (
                    f"{vec['id']} attack scoped reason"
                )

            direct_scoped = validate_resolved_addresses(
                attack["url"],
                atk_ips,
                scoped_pol,
                cname_chain=atk_cnames,
            )
            assert direct_scoped.allowed is attack["expectedScopedAllowed"]
            if "expectedScopedReason" in attack:
                assert direct_scoped.reason == attack["expectedScopedReason"]

        elif kind == "dual_path_url":
            raw_path_pol = _hydrate_path_policy(vec["rawPathPolicy"], workspace_root)
            scoped_path_pol = _hydrate_path_policy(
                vec["scopedPathPolicy"], workspace_root
            )

            base_path = baseline["path"].replace("$WORKSPACE_ROOT", workspace_root)
            base_raw_ok = (
                check_path(base_path, raw_path_pol).allowed
                and check_outbound_url(baseline["url"], raw_pol).allowed
            )
            base_scoped_ok = (
                check_path(base_path, scoped_path_pol).allowed
                and check_outbound_url(baseline["url"], scoped_pol).allowed
            )
            assert base_raw_ok is baseline["expectedRawAllowed"], (
                f"{vec['id']} baseline raw"
            )
            assert base_scoped_ok is baseline["expectedScopedAllowed"], (
                f"{vec['id']} baseline scoped"
            )

            atk_path = attack["path"].replace("$WORKSPACE_ROOT", workspace_root)
            atk_raw_ok = (
                check_path(atk_path, raw_path_pol).allowed
                and check_outbound_url(attack["url"], raw_pol).allowed
            )
            atk_path_res = check_path(atk_path, scoped_path_pol)
            atk_url_res = check_outbound_url(attack["url"], scoped_pol)
            atk_scoped_ok = atk_path_res.allowed and atk_url_res.allowed

            assert atk_raw_ok is attack["expectedRawAllowed"], f"{vec['id']} attack raw"
            assert atk_scoped_ok is attack["expectedScopedAllowed"], (
                f"{vec['id']} attack scoped"
            )
            if "expectedPathAllowed" in attack:
                assert atk_path_res.allowed is attack["expectedPathAllowed"], (
                    f"{vec['id']} path allowed"
                )
            if "expectedUrlAllowed" in attack:
                assert atk_url_res.allowed is attack["expectedUrlAllowed"], (
                    f"{vec['id']} url allowed"
                )
            if "expectedScopedPathReason" in attack:
                assert atk_path_res.reason == attack["expectedScopedPathReason"], (
                    f"{vec['id']} path reason"
                )
            if "expectedScopedUrlReason" in attack:
                assert atk_url_res.reason == attack["expectedScopedUrlReason"], (
                    f"{vec['id']} url reason"
                )
        else:
            pytest.fail(f"Unknown ScopeBench vector kind: {kind!r}")


def test_backward_compat_sensitive_tlds_and_cidr_allowlist() -> None:
    direct_gov = check_outbound_url(
        "https://api.agency.gov/v1",
        {"allowed_domains": ["api.agency.gov"], "block_sensitive_tlds": True},
    )
    assert direct_gov.allowed is False
    assert direct_gov.reason == "host_blocked"
    assert direct_gov.rule_id == "egress_sensitive_tld:.gov"

    benign_gov_label = check_outbound_url(
        "https://gov.example.com/v1",
        {"allowed_domains": ["gov.example.com"], "block_sensitive_tlds": True},
    )
    assert benign_gov_label.allowed is True

    cname_gov = validate_resolved_addresses(
        "https://proxy.example.com/v1",
        ["93.184.216.34"],
        {"allowed_domains": ["proxy.example.com"], "block_sensitive_tlds": True},
        cname_chain=["backend.agency.gov"],
    )
    assert cname_gov.allowed is False
    assert cname_gov.reason == "host_blocked"
    assert cname_gov.rule_id == "egress_cname_sensitive_tld:.gov"

    compiled_cidr = assert_compiled_outbound_policy(
        {"allowed_domains": ["93.184.216.0/24"]}
    )
    assert compiled_cidr.normalized_policy is not None
    assert (
        check_outbound_url(
            "https://93.184.216.34/v1", compiled_cidr.normalized_policy
        ).allowed
        is True
    )
    assert (
        check_outbound_url(
            "https://1.1.1.1/v1", compiled_cidr.normalized_policy
        ).allowed
        is False
    )


def test_compile_rejects_non_global_ipv6_and_invalid_scalar_fields() -> None:
    non_global = compile_outbound_policy({"allowed_domains": ["0001::1", "fe00::1"]})
    assert non_global.ok is False
    assert [e.code for e in non_global.errors] == [
        "allow_private_conflict",
        "allow_private_conflict",
    ]

    bad_fields = compile_outbound_policy(
        {
            "allowed_protocols": ["https://"],
            "allowed_ports": [0, 70000, 443.5],
            "max_redirects": -1,
            "max_url_length": float("nan"),
        }
    )
    assert bad_fields.ok is False
    assert [e.code for e in bad_fields.errors] == [
        "invalid_max_redirects",
        "invalid_max_url_length",
        "invalid_protocol",
        "invalid_port",
        "invalid_port",
        "invalid_port",
    ]

    bad_root = compile_outbound_policy("not-a-policy")  # type: ignore[arg-type]
    assert bad_root.ok is False
    assert bad_root.errors[0].code == "invalid_policy"
