"""Outbound URL policy, SSRF protection, DNS-resolution, and redirect-chain parity tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_cordon import (
    OutboundUrlPolicy,
    check_ip_address,
    check_outbound_url,
    parse_cidr,
    parse_ip_address,
    validate_redirect_chain,
    validate_redirect_hop,
    validate_resolved_addresses,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
EGRESS_VECTORS_PATH = REPO_ROOT / "spec" / "corpus" / "egress-vectors.json"


def _load_vectors() -> dict:
    return json.loads(EGRESS_VECTORS_PATH.read_text(encoding="utf-8"))


def test_shared_ip_ssrf_vectors() -> None:
    vectors = _load_vectors()
    for tc in vectors["ipCases"]:
        parsed = parse_ip_address(tc["input"])
        assert parsed is not None, f"Case {tc['id']}: expected parsed IP"
        assert parsed.version == tc["expectedVersion"], f"Case {tc['id']} version"
        assert parsed.canonical == tc["expectedCanonical"], f"Case {tc['id']} canonical"

        res = check_ip_address(
            tc["input"],
            {"blocked_cidrs": tc.get("blockedCidrs", [])},
        )
        assert res.allowed is tc["expectedAllowed"], f"Case {tc['id']} allowed"
        if "expectedCategory" in tc:
            assert res.category == tc["expectedCategory"], f"Case {tc['id']} category"


def test_shared_url_policy_and_ssrf_vectors() -> None:
    vectors = _load_vectors()
    for tc in vectors["urlCases"]:
        target_url = tc.get("url") or "".join(tc.get("urlParts", ()))
        assert target_url, f"Case {tc['id']} missing url/urlParts"
        res = check_outbound_url(target_url, tc["policy"])
        assert res.allowed is tc["expectedAllowed"], f"Case {tc['id']} ({target_url})"
        if "expectedReason" in tc:
            assert res.reason == tc["expectedReason"], f"Case {tc['id']} reason"


def test_shared_dns_resolution_vectors() -> None:
    vectors = _load_vectors()
    for tc in vectors["dnsCases"]:
        res = validate_resolved_addresses(tc["url"], tc["resolvedIps"], tc["policy"])
        assert res.allowed is tc["expectedAllowed"], f"Case {tc['id']} allowed"
        if "expectedReason" in tc:
            assert res.reason == tc["expectedReason"], f"Case {tc['id']} reason"


def test_shared_redirect_chain_vectors() -> None:
    vectors = _load_vectors()
    for tc in vectors["redirectCases"]:
        res = validate_redirect_chain(tc["initialUrl"], tc["hops"], tc["policy"])
        assert res.allowed is tc["expectedAllowed"], f"Case {tc['id']} allowed"
        if "expectedFinalUrl" in tc:
            assert res.final_url == tc["expectedFinalUrl"], f"Case {tc['id']} final_url"
        if "expectedReason" in tc:
            assert res.reason == tc["expectedReason"], f"Case {tc['id']} reason"
        if "expectedBlockedAtHop" in tc:
            assert res.blocked_at_hop == tc["expectedBlockedAtHop"], (
                f"Case {tc['id']} blocked_at_hop"
            )


def test_adversarial_egress_and_ssrf_edge_cases() -> None:
    assert (
        check_outbound_url("https://08.0.0.1/", {"allowed_domains": ["08.0.0.1"]}).allowed
        is False
    )
    assert (
        check_outbound_url(
            "https://127\u30020\u30020\u30021/", {"allowed_domains": ["127.0.0.1"]}
        ).allowed
        is False
    )
    pct_host = check_outbound_url(
        "https://127%2e0%2e0%2e1/", {"allowed_domains": ["127.0.0.1"]}
    )
    assert pct_host.allowed is False
    assert pct_host.reason == "encoding_smuggling"

    bare_wild = check_outbound_url(
        "https://anything.example.com/", {"allowed_domains": ["*", "*.", "**"]}
    )
    assert bare_wild.allowed is False
    assert bare_wild.reason == "domain_not_allowed"

    zone_public = check_outbound_url(
        "https://[2606:4700:4700::1111%25eth0]/",
        {"allowed_domains": ["2606:4700:4700::1111"]},
    )
    assert zone_public.allowed is False
    assert zone_public.reason == "invalid_host"

    mapped_custom = check_ip_address(
        "::ffff:93.184.216.34", {"blocked_cidrs": ["93.184.216.0/24"]}
    )
    assert mapped_custom.allowed is False
    assert mapped_custom.category == "custom_blocked_cidr"


def test_cidr_validation_and_redirect_and_public_ip_helpers() -> None:
    with pytest.raises(ValueError):
        parse_cidr("not-an-ip/24")
    with pytest.raises(ValueError):
        parse_cidr("10.0.0.1/33")
    with pytest.raises(ValueError):
        parse_cidr("::1/129")

    hop_backslash = validate_redirect_hop(
        "https://api.example.com/start",
        "\\\\169.254.169.254\\latest",
        OutboundUrlPolicy(allowed_domains=("api.example.com",)),
    )
    assert hop_backslash.allowed is False
    assert hop_backslash.reason == "invalid_url"

    bad_ip = validate_resolved_addresses(
        "https://api.example.com/data",
        ["not-an-ip"],
        OutboundUrlPolicy(allowed_domains=("api.example.com",)),
    )
    assert bad_ip.allowed is False
    assert bad_ip.reason == "invalid_ip"

    pub_ip = check_outbound_url(
        "https://93.184.216.34/health",
        OutboundUrlPolicy(allowed_domains=("93.184.216.34",)),
    )
    assert pub_ip.allowed is True
    assert pub_ip.is_ip_literal is True
    assert pub_ip.canonical_ip == "93.184.216.34"

    opt_in_downgrade = validate_redirect_hop(
        "https://api.example.com/a",
        "http://api.example.com/b",
        OutboundUrlPolicy(
            allowed_domains=("api.example.com",),
            allowed_protocols=("https:", "http:"),
            allow_https_downgrade=True,
        ),
    )
    assert opt_in_downgrade.allowed is True
    assert opt_in_downgrade.normalized_url == "http://api.example.com/b"
