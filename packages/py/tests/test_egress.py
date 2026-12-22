"""Outbound URL policy, SSRF protection, DNS-resolution, and redirect-chain parity tests."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import ssl
import threading
from typing import Any, Mapping

import pytest

from mcp_cordon import (
    EgressBlockedError,
    OutboundUrlPolicy,
    PinnedHTTPConnection,
    PinnedHTTPSConnection,
    check_ip_address,
    check_outbound_url,
    parse_cidr,
    parse_ip_address,
    resolve_and_validate_host,
    safe_request_with_pinned_dns,
    sanitize_redirect_headers,
    validate_http_headers,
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
        if "expectedNormalizedUrl" in tc:
            assert res.normalized_url == tc["expectedNormalizedUrl"], (
                f"Case {tc['id']} normalized_url"
            )


def test_shared_dns_resolution_vectors() -> None:
    vectors = _load_vectors()
    for tc in vectors["dnsCases"]:
        res = validate_resolved_addresses(
            tc["url"],
            tc["resolvedIps"],
            tc["policy"],
            cname_chain=tc.get("cnameChain"),
        )
        assert res.allowed is tc["expectedAllowed"], f"Case {tc['id']} allowed"
        if "expectedReason" in tc:
            assert res.reason == tc["expectedReason"], f"Case {tc['id']} reason"


def test_shared_redirect_chain_vectors() -> None:
    vectors = _load_vectors()
    for tc in vectors["redirectCases"]:
        res = validate_redirect_chain(
            tc["initialUrl"],
            tc["hops"],
            tc["policy"],
            initial_resolved_ips=tc.get("initialResolvedIps"),
            initial_cname_chain=tc.get("initialCnameChain"),
        )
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


def test_b5_nb1_nb6_nb7_nb8_regressions() -> None:
    # B5: >4300-digit numeric host fails closed without ValueError
    huge_host = check_outbound_url(
        "https://" + ("9" * 5000) + "/", {"allowed_domains": ["example.com"]}
    )
    assert huge_host.allowed is False
    assert huge_host.reason == "invalid_host"
    assert parse_ip_address("9" * 5000) is None
    assert parse_ip_address("0x" + ("f" * 100)) is None

    # NB1: None or missing location fails closed cleanly (never coerced to "None")
    none_loc = validate_redirect_chain(
        "https://api.example.com/start",
        [{"location": None}],
        {"allowed_domains": ["api.example.com"]},
    )
    assert none_loc.allowed is False
    assert none_loc.reason == "invalid_url"
    assert none_loc.blocked_at_hop == 0

    missing_loc = validate_redirect_chain(
        "https://api.example.com/start",
        [{}],
        {"allowed_domains": ["api.example.com"]},
    )
    assert missing_loc.allowed is False
    assert missing_loc.reason == "invalid_url"

    # NB6: NaN / negative max_redirects & hop_index fail closed
    nan_max = validate_redirect_hop(
        "https://api.example.com/a",
        "/b",
        {"allowed_domains": ["api.example.com"], "max_redirects": float("nan")},
    )
    assert nan_max.allowed is False
    assert nan_max.reason == "max_redirects_exceeded"

    neg_hop = validate_redirect_hop(
        "https://api.example.com/a",
        "/b",
        {"allowed_domains": ["api.example.com"], "max_redirects": 5},
        hop_index=-1,
    )
    assert neg_hop.allowed is False
    assert neg_hop.reason == "max_redirects_exceeded"

    # NB7: direct self-redirect blocked even without visited_urls
    self_redir = validate_redirect_hop(
        "https://api.example.com/a",
        "https://api.example.com/a",
        {"allowed_domains": ["api.example.com"]},
    )
    assert self_redir.allowed is False
    assert self_redir.reason == "redirect_loop"

    # NB8: bare str passed to resolved_ips fails closed
    bare_str = validate_resolved_addresses(
        "https://api.example.com/v1",
        "93.184.216.34",  # type: ignore[arg-type]
        {"allowed_domains": ["api.example.com"]},
    )
    assert bare_str.allowed is False
    assert bare_str.reason == "invalid_ip"


def test_p0_2_and_p2_7_encoding_length_and_punycode() -> None:
    policy = {"allowed_domains": ["*.example.com", "api.example.com"]}

    for bad_url in [
        "https://api.example.com/%00",
        "https://api.example.com/%09",
        "https://api.example.com/%0a",
        "https://api.example.com/%0b",
        "https://api.example.com/%0c",
        "https://api.example.com/%0d",
        "https://api.example.com/%c1%9c",
        "https://api.example.com/%250a",
        "https://api.example.com/%250d",
        "https://api.example.com/%25c0%25af",
    ]:
        res = check_outbound_url(bad_url, policy)
        assert res.allowed is False, f"Expected {bad_url} blocked"
        assert res.reason == "encoding_smuggling"

    assert (
        check_outbound_url(
            "https://api.example.com/search?discount=50%25&q=hello%20world", policy
        ).allowed
        is True
    )
    # F-05: single-encoded %25 followed by hex-starting ASCII text stays allowed
    assert (
        check_outbound_url("https://api.example.com/?q=100%25facade", policy).allowed
        is True
    )

    # URL length bounds: raw and post-NFKC (U+FDFA expands 18x)
    expanded = "https://api.example.com/" + ("\ufdfa" * 20)
    assert len(expanded) < 128
    len_res = check_outbound_url(expanded, {**policy, "max_url_length": 256})
    assert len_res.allowed is False
    assert len_res.reason == "invalid_url"
    assert len_res.rule_id == "egress_url_too_long"

    huge_ascii = "https://api.example.com/" + ("a" * 8200)
    assert check_outbound_url(huge_ascii, policy).rule_id == "egress_url_too_long"

    huge_nfkc = "https://api.example.com/" + ("\ufdfa" * 500)
    assert len(huge_nfkc) < 8192
    assert check_outbound_url(huge_nfkc, policy).rule_id == "egress_url_too_long"

    # Strict RFC 3492 punycode validation
    assert (
        check_outbound_url("https://xn--zzzzzzzzzzz.example.com/", policy).reason
        == "invalid_host"
    )
    assert (
        check_outbound_url("https://xn--9999999999.example.com/", policy).reason
        == "invalid_host"
    )
    assert (
        check_outbound_url("https://xn--abc-.example.com/", policy).reason
        == "invalid_host"
    )
    assert (
        check_outbound_url("https://xn---a.example.com/", policy).reason
        == "invalid_host"
    )
    assert (
        check_outbound_url("https://xn--bcher-kva.example.com/books", policy).allowed
        is True
    )
    # 10 'z's (xn--zzzzzzzzzz) is mathematically valid RFC 3492 punycode for CJK "衞箥糪縖"
    assert (
        check_outbound_url("https://xn--zzzzzzzzzz.example.com/", policy).allowed
        is True
    )


def test_p1_5_redirect_header_sanitization_and_http_header_validation() -> None:
    headers = {
        "Authorization": "Bearer secret-token",
        "Proxy-Authorization": "Basic abc",
        "Cookie": "session=xyz",
        "X-Trace-Id": "req-123",
    }

    assert (
        sanitize_redirect_headers(
            "https://api.example.com/v1", "https://api.example.com:443/v2", headers
        )
        == headers
    )

    for target in [
        "https://cdn.example.com/v2",
        "http://api.example.com/v2",
        "https://api.example.com:8443/v2",
        "not-a-valid-url",
    ]:
        assert sanitize_redirect_headers(
            "https://api.example.com/v1", target, headers
        ) == {"X-Trace-Id": "req-123"}

    assert validate_http_headers(headers).valid is True
    assert validate_http_headers({"Bad Header": "val"}).reason == "invalid_header_name"

    for bad_val in [
        "ok\r\nX-Injected: 1",
        "ok\nX-Injected: 1",
        "ok\rX-Injected: 1",
        "ok\x00null",
        "ok\x07bell",
        "ok\u0085nel",
        "ok\u2028ls",
        "ok\u2029ps",
        "ok\u010d\u010acrlf",
        "café",
    ]:
        res = validate_http_headers({"X-Custom": bad_val})
        assert res.valid is False
        assert res.reason == "invalid_header_value"


def test_p0_1_and_p1_6_dns_rebinding_pinned_connections_and_cname(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = OutboundUrlPolicy(allowed_domains=("rebind.example.com", "cdn.example.com"))

    dns_ok = validate_resolved_addresses(
        "https://rebind.example.com/data",
        ["93.184.216.34", "2606:4700:4700::1111"],
        policy,
        cname_chain=["d1234.cloudfront.net."],
    )
    assert dns_ok.allowed is True
    assert dns_ok.validated_ips == ("93.184.216.34", "2606:4700:4700::1111")

    # Verify PinnedHTTPSConnection connects directly to pinned_ip while preserving TLS SNI & Host
    dialed: list[tuple[str, int]] = []
    wrapped_sni: list[str | None] = []

    class FakeContext:
        verify_mode = ssl.CERT_REQUIRED
        check_hostname = True

        def wrap_socket(self, sock: Any, *, server_hostname: str | None = None) -> Any:
            wrapped_sni.append(server_hostname)
            return sock

    conn = PinnedHTTPSConnection(
        "rebind.example.com",
        port=443,
        pinned_ip="93.184.216.34",
        context=FakeContext(),  # type: ignore[arg-type]
    )

    def fake_create_connection(
        address: tuple[str, int], *_args: Any, **_kwargs: Any
    ) -> object:
        dialed.append(address)
        return object()

    monkeypatch.setattr(conn, "_create_connection", fake_create_connection)
    conn.connect()
    assert dialed == [("93.184.216.34", 443)]
    assert wrapped_sni == ["rebind.example.com"]
    assert conn.host == "rebind.example.com"

    # TTL=0 DNS rebinding simulation against 127.0.0.1, 0.0.0.0, and 169.254.169.254
    for rebound_ip in ("127.0.0.1", "0.0.0.0", "169.254.169.254"):
        calls = {"n": 0}

        def rebinding_resolver(_host: str, _port: int) -> list[str]:
            calls["n"] += 1
            return ["93.184.216.34"] if calls["n"] == 1 else [rebound_ip]

        captured: dict[str, Any] = {}

        class MockResponse:
            status = 200

            def getheaders(self) -> list[tuple[str, str]]:
                return [("Content-Type", "text/plain")]

            def read(self, _n: int = -1) -> bytes:
                return b"ok"

        class MockConn:
            def __init__(self, **kwargs: Any) -> None:
                captured.update(kwargs)

            def request(
                self,
                method: str,
                path: str,
                body: Any = None,
                headers: Mapping[str, str] | None = None,
            ) -> None:
                captured["method"] = method
                captured["path"] = path
                captured["headers"] = dict(headers or {})

            def getresponse(self) -> MockResponse:
                return MockResponse()

            def close(self) -> None:
                pass

        resp = safe_request_with_pinned_dns(
            "https://rebind.example.com/v1/resource",
            policy,
            resolver=rebinding_resolver,
            connection_factory=lambda **kw: MockConn(**kw),
        )
        assert calls["n"] == 1
        assert resp.status == 200
        assert resp.validated_ips == ("93.184.216.34",)
        assert captured["pinned_ip"] == "93.184.216.34"
        assert captured["host"] == "rebind.example.com"
        assert captured["headers"]["Host"] == "rebind.example.com"

        # Call 2 hits rebound IP and fails closed BEFORE connecting
        conn_invoked = {"called": False}

        def fail_if_called(**_kw: Any) -> Any:
            conn_invoked["called"] = True
            return MockConn()

        with pytest.raises(EgressBlockedError) as exc_info:
            safe_request_with_pinned_dns(
                "https://rebind.example.com/v1/resource",
                policy,
                resolver=rebinding_resolver,
                connection_factory=fail_if_called,
            )
        assert exc_info.value.reason == "ssrf_blocked"
        assert conn_invoked["called"] is False

    # Mixed multi-record A/AAAA via resolve_and_validate_host
    for mixed in (
        ["93.184.216.34", "127.0.0.1"],
        ["93.184.216.34", "0.0.0.0"],
        ["93.184.216.34", "::1"],
    ):
        res = resolve_and_validate_host(
            "https://rebind.example.com/v1",
            policy,
            resolver=lambda _h, _p, ips=mixed: ips,
        )
        assert res.allowed is False
        assert res.reason == "ssrf_blocked"

    # CNAME blocking via resolve_and_validate_host
    cname_res = resolve_and_validate_host(
        "https://rebind.example.com/v1",
        policy,
        resolver=lambda _h, _p: ["93.184.216.34"],
        cname_resolver=lambda h: ["metadata.google.internal"]
        if h == "rebind.example.com"
        else [],
    )
    assert cname_res.allowed is False
    assert cname_res.reason == "ssrf_blocked"

    # CNAME loop fails closed with invalid_host
    cname_loop = resolve_and_validate_host(
        "https://rebind.example.com/v1",
        policy,
        resolver=lambda _h, _p: ["93.184.216.34"],
        cname_resolver=lambda h: ["alias.example.net"]
        if h == "rebind.example.com"
        else ["rebind.example.com"],
    )
    assert cname_loop.allowed is False
    assert cname_loop.reason == "invalid_host"

    # Cross-origin redirect in safe_request_with_pinned_dns strips Authorization & Cookie
    seen_headers_per_hop: list[dict[str, str]] = []

    class RedirectMockResp:
        def __init__(self, status: int, hdrs: list[tuple[str, str]], data: bytes) -> None:
            self.status = status
            self._hdrs = hdrs
            self._data = data

        def getheaders(self) -> list[tuple[str, str]]:
            return self._hdrs

        def read(self, _n: int = -1) -> bytes:
            return self._data

    class RedirectMockConn:
        def __init__(self, **kwargs: Any) -> None:
            self._host = kwargs["host"]

        def request(
            self,
            _method: str,
            _path: str,
            body: Any = None,
            headers: Mapping[str, str] | None = None,
        ) -> None:
            seen_headers_per_hop.append(dict(headers or {}))

        def getresponse(self) -> RedirectMockResp:
            if self._host == "rebind.example.com":
                return RedirectMockResp(
                    302, [("Location", "https://cdn.example.com/final")], b""
                )
            return RedirectMockResp(200, [], b"done")

        def close(self) -> None:
            pass

    redir_resp = safe_request_with_pinned_dns(
        "https://rebind.example.com/start",
        policy,
        headers={
            "Authorization": "Bearer top-secret",
            "Cookie": "sid=123",
            "X-Keep": "yes",
        },
        resolver=lambda _h, _p: ["93.184.216.34"],
        connection_factory=lambda **kw: RedirectMockConn(**kw),
    )
    assert redir_resp.final_url == "https://cdn.example.com/final"
    assert redir_resp.redirect_count == 1
    assert seen_headers_per_hop[0].get("Authorization") == "Bearer top-secret"
    assert seen_headers_per_hop[0].get("Cookie") == "sid=123"
    assert "Authorization" not in seen_headers_per_hop[1]
    assert "Cookie" not in seen_headers_per_hop[1]
    assert seen_headers_per_hop[1].get("X-Keep") == "yes"

    # Real local loopback HTTP server verifies PinnedHTTPConnection connects to pinned_ip + sends virtual Host header
    observed_host: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            observed_host.append(self.headers.get("Host"))
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"pinned-py-ok")

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        live = safe_request_with_pinned_dns(
            f"http://virtual.example.test:{port}/ping",
            OutboundUrlPolicy(
                allowed_domains=("virtual.example.test",),
                allowed_protocols=("http:",),
                allowed_ports=(port,),
                allow_private_networks=True,
            ),
            resolver=lambda _h, _p: ["127.0.0.1"],
        )
        assert live.status == 200
        assert live.body == b"pinned-py-ok"
        assert observed_host == [f"virtual.example.test:{port}"]
        assert isinstance(
            PinnedHTTPConnection("virtual.example.test", port=port, pinned_ip="127.0.0.1"),
            PinnedHTTPConnection,
        )
    finally:
        server.shutdown()
        server.server_close()


def test_f02_f03_f04_host_header_cname_depth_and_ipv6_connection() -> None:
    policy = OutboundUrlPolicy(
        allowed_domains=("a.example.com", "b.example.com", "93.184.216.34")
    )

    # F-02: sanitize_redirect_headers strips Host on cross-origin and preserves on same-origin
    hdrs = {"Host": "a.example.com", "Authorization": "Bearer tok", "X-Custom": "1"}
    assert (
        sanitize_redirect_headers(
            "https://a.example.com/v1", "https://a.example.com/v2", hdrs
        )
        == hdrs
    )
    assert sanitize_redirect_headers(
        "https://a.example.com/v1", "https://b.example.com/v2", hdrs
    ) == {"X-Custom": "1"}

    # F-02: Spoofed caller Host header fails closed BEFORE connecting
    spoof_called = {"called": False}

    def fail_conn(**_kw: Any) -> Any:
        spoof_called["called"] = True
        raise AssertionError("should not connect")

    with pytest.raises(EgressBlockedError) as exc_info:
        safe_request_with_pinned_dns(
            "https://a.example.com/v1",
            policy,
            headers={"Host": "spoofed-internal.corp.internal"},
            resolver=lambda _h, _p: ["93.184.216.34"],
            connection_factory=fail_conn,
        )
    assert exc_info.value.rule_id == "egress_host_header_mismatch"
    assert spoof_called["called"] is False

    # F-02: Caller-supplied matching Host is updated across cross-origin 302 redirect
    observed_hosts: list[str | None] = []

    class Resp:
        def __init__(self, status: int, r_hdrs: list[tuple[str, str]], data: bytes) -> None:
            self.status = status
            self._hdrs = r_hdrs
            self._data = data

        def getheaders(self) -> list[tuple[str, str]]:
            return self._hdrs

        def read(self, _n: int = -1) -> bytes:
            return self._data

    class Conn:
        def __init__(self, **kw: Any) -> None:
            self._host = kw["host"]

        def request(
            self,
            _method: str,
            _path: str,
            body: Any = None,
            headers: Mapping[str, str] | None = None,
        ) -> None:
            observed_hosts.append((headers or {}).get("Host"))

        def getresponse(self) -> Resp:
            if self._host == "a.example.com":
                return Resp(302, [("Location", "https://b.example.com/final")], b"")
            return Resp(200, [], b"ok")

        def close(self) -> None:
            pass

    hop_resp = safe_request_with_pinned_dns(
        "https://a.example.com/start",
        policy,
        headers={"Host": "a.example.com", "X-Keep": "ok"},
        resolver=lambda _h, _p: ["93.184.216.34"],
        connection_factory=lambda **kw: Conn(**kw),
    )
    assert hop_resp.final_url == "https://b.example.com/final"
    assert observed_hosts == ["a.example.com", "b.example.com"]

    # F-03: CNAME chain exceeding max_cname_depth fails closed (SSRF and benign)
    ssrf_chain = {
        "a.example.com": ["c1.example.net"],
        "c1.example.net": ["c2.example.net"],
        "c2.example.net": ["c3.example.net"],
        "c3.example.net": ["metadata.google.internal"],
    }
    deep_ssrf = resolve_and_validate_host(
        "https://a.example.com/",
        policy,
        resolver=lambda _h, _p: ["93.184.216.34"],
        cname_resolver=lambda h: ssrf_chain.get(h, []),
        max_cname_depth=3,
    )
    assert deep_ssrf.allowed is False

    benign_chain = {
        "a.example.com": ["c1.example.net"],
        "c1.example.net": ["c2.example.net"],
        "c2.example.net": ["c3.example.net"],
        "c3.example.net": ["c4.example.net"],
    }
    deep_benign = resolve_and_validate_host(
        "https://a.example.com/",
        policy,
        resolver=lambda _h, _p: ["93.184.216.34"],
        cname_resolver=lambda h: benign_chain.get(h, []),
        max_cname_depth=3,
    )
    assert deep_benign.allowed is False
    assert deep_benign.rule_id == "egress_max_cname_depth_exceeded"

    # F-03: Invalid max_cname_depth (0, -1, NaN) fails closed
    for bad_depth in (0, -1, float("nan")):
        bad_res = resolve_and_validate_host(
            "https://a.example.com/",
            policy,
            resolver=lambda _h, _p: ["93.184.216.34"],
            cname_resolver=lambda _h: [],
            max_cname_depth=bad_depth,  # type: ignore[arg-type]
        )
        assert bad_res.allowed is False
        assert bad_res.rule_id == "egress_invalid_max_cname_depth"

    # F-04 + Python 3.10 compat: both unbracketed & bracketed IPv6 literals with port=None or explicit port
    # must consistently store unbracketed self.host and exact port (preventing double-bracketed Host headers).
    for raw_host in ("2606:4700:4700::1111", "[2606:4700:4700::1111]"):
        v6_http_default = PinnedHTTPConnection(
            raw_host, pinned_ip="2606:4700:4700::1111"
        )
        assert v6_http_default.host == "2606:4700:4700::1111"
        assert v6_http_default.port == 80

        v6_http_custom = PinnedHTTPConnection(
            raw_host, port=8443, pinned_ip="2606:4700:4700::1111"
        )
        assert v6_http_custom.host == "2606:4700:4700::1111"
        assert v6_http_custom.port == 8443

        v6_https_default = PinnedHTTPSConnection(
            raw_host, pinned_ip="2606:4700:4700::1111"
        )
        assert v6_https_default.host == "2606:4700:4700::1111"
        assert v6_https_default.port == 443

        v6_https_custom = PinnedHTTPSConnection(
            raw_host, port=8443, pinned_ip="2606:4700:4700::1111"
        )
        assert v6_https_custom.host == "2606:4700:4700::1111"
        assert v6_https_custom.port == 8443
