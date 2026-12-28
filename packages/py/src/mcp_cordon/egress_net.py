"""Zero-dependency IP-pinning DNS resolution, HTTP/HTTPS connection classes,
and manual-redirect request helper for SSRF & DNS-rebinding defense.

Pure Python 3 stdlib only (`http.client`, `socket`, `ssl`).
"""

from __future__ import annotations

import http.client
import socket
import ssl
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from .downloads import DownloadSizeLimiter
from .recovery import resolve_recovery_hint, sanitize_public_rule_id
from .egress import (
    OutboundUrlCheckResult,
    OutboundUrlPolicy,
    OutboundUrlPolicyInput,
    check_outbound_url,
    parse_ip_address,
    sanitize_redirect_headers,
    validate_http_headers,
    validate_redirect_hop,
    validate_resolved_addresses,
)

DnsResolverFn = Callable[[str, int], Sequence[str]]
CnameResolverFn = Callable[[str], Sequence[str]]

_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_DEFAULT_MAX_CNAME_DEPTH = 10


class EgressBlockedError(PermissionError):
    """Raised when an outbound request, DNS resolution, redirect, or header fails egress checks."""

    def __init__(
        self,
        message: str,
        *,
        reason: str | None = None,
        rule_id: str | None = None,
        result: OutboundUrlCheckResult | None = None,
        recovery_hint: str | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.rule_id = rule_id
        self.result = result
        self.recovery_hint: str = (
            recovery_hint
            or (result.recovery_hint if result is not None else None)
            or resolve_recovery_hint(
                category="egress",
                reason=reason or (result.reason if result is not None else None),
                rule_id=rule_id or (result.rule_id if result is not None else None),
            )
        )
        self.code = "MCP_CORDON_EGRESS_BLOCKED"


@dataclass(frozen=True)
class PinnedHttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    final_url: str
    redirect_count: int
    validated_ips: tuple[str, ...]


def _default_getaddrinfo_ips(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    seen: set[str] = set()
    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        addr = str(sockaddr[0])
        if addr not in seen:
            seen.add(addr)
            ips.append(addr)
    return ips


def _resolve_cname_chain_safe(
    hostname: str,
    cname_resolver: CnameResolverFn,
    max_depth: int = _DEFAULT_MAX_CNAME_DEPTH,
) -> tuple[bool, list[str], str | None]:
    if (
        isinstance(max_depth, bool)
        or not isinstance(max_depth, int)
        or max_depth < 1
    ):
        return (False, [], "egress_invalid_max_cname_depth")

    chain: list[str] = []
    visited: set[str] = {hostname.lower()}
    current = hostname

    for depth in range(max_depth + 1):
        try:
            targets = cname_resolver(current)
        except Exception:
            return (False, chain, "egress_cname_lookup_failed")

        if not targets:
            break

        if depth == max_depth:
            for target in targets:
                chain.append(str(target))
            return (False, chain, "egress_max_cname_depth_exceeded")

        next_hop: str | None = None
        for target in targets:
            clean = str(target).lower().rstrip(".")
            if clean in visited:
                return (False, chain, "egress_cname_loop")
            chain.append(str(target))
            visited.add(clean)
            if next_hop is None:
                next_hop = clean

        if next_hop is None:
            break
        current = next_hop

    return (True, chain, None)


def resolve_and_validate_host(
    raw_url: str,
    policy: OutboundUrlPolicyInput = None,
    *,
    resolver: DnsResolverFn | None = None,
    cname_resolver: CnameResolverFn | None = None,
    max_cname_depth: int = _DEFAULT_MAX_CNAME_DEPTH,
) -> OutboundUrlCheckResult:
    """Validate an outbound URL, resolve all A/AAAA records (+ optional CNAME chain),
    and fail closed if any IP or CNAME target is blocked.
    """
    url_res = check_outbound_url(raw_url, policy)
    if not url_res.allowed or url_res.hostname is None or url_res.port is None:
        return url_res

    if url_res.is_ip_literal and url_res.canonical_ip is not None:
        return url_res

    cname_chain: list[str] | None = None
    if cname_resolver is not None:
        ok, chain, err_rule = _resolve_cname_chain_safe(
            url_res.hostname, cname_resolver, max_depth=max_cname_depth
        )
        if not ok:
            if chain:
                pre_check = validate_resolved_addresses(
                    raw_url, ("93.184.216.34",), policy, cname_chain=chain
                )
                if not pre_check.allowed and pre_check.reason in (
                    "ssrf_blocked",
                    "host_blocked",
                ):
                    return pre_check
            return OutboundUrlCheckResult(
                allowed=False,
                reason="invalid_host",
                rule_id=err_rule or "egress_cname_lookup_failed",
                protocol=url_res.protocol,
                hostname=url_res.hostname,
                port=url_res.port,
                recovery_hint=resolve_recovery_hint(
                    category="egress",
                    reason="invalid_host",
                    rule_id=err_rule or "egress_cname_lookup_failed",
                ),
            )
        if chain:
            cname_chain = chain

    try:
        resolved_ips = (
            list(resolver(url_res.hostname, url_res.port))
            if resolver is not None
            else _default_getaddrinfo_ips(url_res.hostname, url_res.port)
        )
    except OSError:
        return OutboundUrlCheckResult(
            allowed=False,
            reason="dns_resolution_empty",
            rule_id="egress_dns_lookup_failed",
            protocol=url_res.protocol,
            hostname=url_res.hostname,
            port=url_res.port,
            recovery_hint=resolve_recovery_hint(
                category="egress",
                reason="dns_resolution_empty",
                rule_id="egress_dns_lookup_failed",
            ),
        )
    except Exception:
        return OutboundUrlCheckResult(
            allowed=False,
            reason="dns_resolution_empty",
            rule_id="egress_dns_lookup_failed",
            protocol=url_res.protocol,
            hostname=url_res.hostname,
            port=url_res.port,
            recovery_hint=resolve_recovery_hint(
                category="egress",
                reason="dns_resolution_empty",
                rule_id="egress_dns_lookup_failed",
            ),
        )

    return validate_resolved_addresses(
        raw_url,
        resolved_ips,
        policy,
        cname_chain=cname_chain,
    )


def _validate_pinned_ip_arg(pinned_ip: str) -> str:
    parsed = parse_ip_address(pinned_ip) if isinstance(pinned_ip, str) else None
    if parsed is None or parsed.zone_id is not None:
        raise EgressBlockedError(
            "mcp-cordon: invalid pinned IP address",
            reason="invalid_ip",
            rule_id="egress_invalid_pinned_ip",
        )
    return parsed.canonical


def _format_host_for_http_client(host: str) -> str:
    if isinstance(host, str) and ":" in host and not (
        host.startswith("[") and host.endswith("]")
    ):
        parsed = parse_ip_address(host)
        if parsed is not None and parsed.version == 6:
            return f"[{host}]"
    return host


class PinnedHTTPConnection(http.client.HTTPConnection):
    """`http.client.HTTPConnection` that connects directly to a pre-validated `pinned_ip`
    without re-querying DNS while preserving the original `host` for the HTTP `Host` header.
    """

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ip: str,
        timeout: float | None = socket._GLOBAL_DEFAULT_TIMEOUT,  # type: ignore[assignment]
        source_address: tuple[str, int] | None = None,
        blocksize: int = 8192,
    ) -> None:
        self.pinned_ip = _validate_pinned_ip_arg(pinned_ip)
        super().__init__(
            _format_host_for_http_client(host),
            port=port,
            timeout=timeout,
            source_address=source_address,
            blocksize=blocksize,
        )
        # CPython 3.10's HTTPConnection._get_hostport leaves brackets when port is not None.
        if self.host.startswith("[") and self.host.endswith("]"):
            self.host = self.host[1:-1]

    def connect(self) -> None:
        self.sock = self._create_connection(
            (self.pinned_ip, self.port), self.timeout, self.source_address
        )
        if self._tunnel_host:
            self._tunnel()


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """`http.client.HTTPSConnection` that connects directly to a pre-validated `pinned_ip`
    without re-querying DNS while preserving TLS SNI (`server_hostname=self.host`),
    certificate hostname verification, and the HTTP `Host` header.
    """

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ip: str,
        timeout: float | None = socket._GLOBAL_DEFAULT_TIMEOUT,  # type: ignore[assignment]
        source_address: tuple[str, int] | None = None,
        context: ssl.SSLContext | None = None,
        blocksize: int = 8192,
    ) -> None:
        self.pinned_ip = _validate_pinned_ip_arg(pinned_ip)
        if context is None:
            context = ssl.create_default_context()
        super().__init__(
            _format_host_for_http_client(host),
            port=port,
            timeout=timeout,
            source_address=source_address,
            context=context,
            blocksize=blocksize,
        )
        # CPython 3.10's HTTPConnection._get_hostport leaves brackets when port is not None.
        if self.host.startswith("[") and self.host.endswith("]"):
            self.host = self.host[1:-1]

    def connect(self) -> None:
        raw_sock = self._create_connection(
            (self.pinned_ip, self.port), self.timeout, self.source_address
        )
        if self._tunnel_host:
            self.sock = raw_sock
            self._tunnel()
            server_hostname = self._tunnel_host
        else:
            server_hostname = self.host
        self.sock = self._context.wrap_socket(
            raw_sock, server_hostname=server_hostname
        )


def _extract_request_path(normalized_url: str) -> str:
    scheme_idx = normalized_url.find("://")
    if scheme_idx == -1:
        return "/"
    after_slashes = normalized_url[scheme_idx + 3 :]
    slash_idx = after_slashes.find("/")
    path_with_frag = "/" if slash_idx == -1 else after_slashes[slash_idx:]
    hash_idx = path_with_frag.find("#")
    path = path_with_frag if hash_idx == -1 else path_with_frag[:hash_idx]
    return path or "/"


def _build_host_header(hostname: str, protocol: str, port: int) -> str:
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    is_default = (protocol == "https:" and port == 443) or (
        protocol == "http:" and port == 80
    )
    return host_part if is_default else f"{host_part}:{port}"


def _matches_expected_host_header(
    raw_value: Any, hostname: str, protocol: str, port: int
) -> bool:
    if not isinstance(raw_value, str):
        return False
    lower = raw_value.strip().lower()
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    canonical = _build_host_header(hostname, protocol, port).lower()
    with_explicit_port = f"{host_part}:{port}".lower()
    return lower in (canonical, with_explicit_port)


def safe_request_with_pinned_dns(
    raw_url: str,
    policy: OutboundUrlPolicyInput = None,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    body: bytes | str | None = None,
    timeout: float = 30.0,
    max_response_bytes: int | None = None,
    resolver: DnsResolverFn | None = None,
    cname_resolver: CnameResolverFn | None = None,
    max_cname_depth: int = _DEFAULT_MAX_CNAME_DEPTH,
    ssl_context: ssl.SSLContext | None = None,
    connection_factory: Callable[..., Any] | None = None,
) -> PinnedHttpResponse:
    """Perform an HTTP/HTTPS request with single-lookup IP-pinned sockets, preserved TLS SNI
    and `Host` header, strict HTTP header validation, manual redirect re-validation with
    cross-origin credential header stripping, and optional streaming byte-size enforcement.
    """
    current_method = method.upper()
    current_headers: dict[str, Any] = dict(headers) if headers else {}
    current_body = body

    hdr_check = validate_http_headers(current_headers)
    if not hdr_check.valid:
        raise EgressBlockedError(
            "mcp-cordon: invalid HTTP header blocked by egress policy",
            reason=hdr_check.reason,
            rule_id=hdr_check.rule_id,
            recovery_hint=hdr_check.recovery_hint,
        )

    current_url = raw_url
    visited_urls: set[str] = set()
    redirect_count = 0

    while True:
        resolved = resolve_and_validate_host(
            current_url,
            policy,
            resolver=resolver,
            cname_resolver=cname_resolver,
            max_cname_depth=max_cname_depth,
        )
        if (
            not resolved.allowed
            or resolved.normalized_url is None
            or resolved.hostname is None
            or resolved.protocol is None
            or resolved.port is None
            or not resolved.validated_ips
        ):
            raise EgressBlockedError(
                f"mcp-cordon: outbound request blocked ({sanitize_public_rule_id(resolved.rule_id or resolved.reason or 'denied')})",
                reason=resolved.reason,
                rule_id=resolved.rule_id,
                result=resolved,
            )

        if resolved.protocol not in ("http:", "https:"):
            raise EgressBlockedError(
                "mcp-cordon: unsupported protocol for HTTP request",
                reason="protocol_not_allowed",
                rule_id="egress_protocol_not_allowed",
                result=resolved,
            )

        normalized_url = resolved.normalized_url
        visited_urls.add(normalized_url)

        expected_host = _build_host_header(
            resolved.hostname, resolved.protocol, resolved.port
        )
        request_headers: dict[str, Any] = {}
        for k, v in current_headers.items():
            if str(k).lower() == "host":
                if not _matches_expected_host_header(
                    v, resolved.hostname, resolved.protocol, resolved.port
                ):
                    raise EgressBlockedError(
                        "mcp-cordon: Host header does not match validated destination",
                        reason="invalid_header_value",
                        rule_id="egress_host_header_mismatch",
                        result=resolved,
                    )
                continue
            request_headers[k] = v
        request_headers["Host"] = expected_host

        hdr_check = validate_http_headers(request_headers)
        if not hdr_check.valid:
            raise EgressBlockedError(
                "mcp-cordon: invalid HTTP header blocked by egress policy",
                reason=hdr_check.reason,
                rule_id=hdr_check.rule_id,
                recovery_hint=hdr_check.recovery_hint,
            )

        pinned_ip = resolved.validated_ips[0]
        if connection_factory is not None:
            conn = connection_factory(
                protocol=resolved.protocol,
                host=resolved.hostname,
                port=resolved.port,
                pinned_ip=pinned_ip,
                timeout=timeout,
                context=ssl_context,
            )
        elif resolved.protocol == "https:":
            conn = PinnedHTTPSConnection(
                resolved.hostname,
                port=resolved.port,
                pinned_ip=pinned_ip,
                timeout=timeout,
                context=ssl_context,
            )
        else:
            conn = PinnedHTTPConnection(
                resolved.hostname,
                port=resolved.port,
                pinned_ip=pinned_ip,
                timeout=timeout,
            )

        try:
            req_path = _extract_request_path(normalized_url)
            conn.request(
                current_method, req_path, body=current_body, headers=request_headers
            )
            resp = conn.getresponse()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            status = resp.status
            if max_response_bytes is not None:
                limiter = DownloadSizeLimiter(max_response_bytes)
                resp_body = limiter.read_stream(resp)
            else:
                resp_body = resp.read()
        finally:
            conn.close()

        if status in _REDIRECT_STATUS_CODES:
            location = resp_headers.get("location")
            if not location:
                raise EgressBlockedError(
                    "mcp-cordon: redirect response missing Location header",
                    reason="invalid_url",
                    rule_id="egress_missing_redirect_location",
                )

            hop_check = validate_redirect_hop(
                normalized_url,
                location,
                policy,
                hop_index=redirect_count,
                visited_urls=visited_urls,
            )
            if not hop_check.allowed or hop_check.normalized_url is None:
                raise EgressBlockedError(
                    f"mcp-cordon: redirect blocked ({sanitize_public_rule_id(hop_check.rule_id or hop_check.reason or 'denied')})",
                    reason=hop_check.reason,
                    rule_id=hop_check.rule_id,
                    result=hop_check,
                )

            current_headers = sanitize_redirect_headers(
                normalized_url, hop_check.normalized_url, current_headers
            )
            if status == 303 or (status in (301, 302) and current_method == "POST"):
                current_method = "GET"
                current_body = None

            current_url = hop_check.normalized_url
            redirect_count += 1
            continue

        return PinnedHttpResponse(
            status=status,
            headers=resp_headers,
            body=resp_body,
            final_url=normalized_url,
            redirect_count=redirect_count,
            validated_ips=resolved.validated_ips,
        )
