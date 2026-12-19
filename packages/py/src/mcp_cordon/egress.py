"""Outbound URL policy, SSRF protection, DNS-resolution validation, and redirect-hop checking.

Strictly zero runtime dependencies and zero network I/O.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import AbstractSet, Any, Literal, Mapping, Sequence

IpBlockCategory = Literal[
    "loopback",
    "unspecified",
    "private",
    "link_local",
    "cgnat",
    "multicast",
    "reserved",
    "custom_blocked_cidr",
]

OutboundUrlDenyReason = Literal[
    "invalid_url",
    "encoding_smuggling",
    "userinfo_not_allowed",
    "protocol_not_allowed",
    "protocol_downgrade",
    "invalid_host",
    "ssrf_blocked",
    "host_blocked",
    "port_not_allowed",
    "domain_not_allowed",
    "dns_resolution_empty",
    "invalid_ip",
    "max_redirects_exceeded",
    "redirect_loop",
]

DEFAULT_ALLOWED_PROTOCOLS: tuple[str, ...] = ("https:",)
DEFAULT_MAX_REDIRECTS = 5

_PROTOCOL_DEFAULT_PORTS: dict[str, int] = {
    "https:": 443,
    "http:": 80,
}

_DEFAULT_BLOCKED_EXACT_HOSTS: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

_DEFAULT_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
)

_IPV4_MAX = 0xFFFFFFFF
_IPV6_MAX = (1 << 128) - 1
_IPV4_MAPPED_PREFIX = 0xFFFF << 32
_IPV4_MAPPED_MASK = _IPV6_MAX ^ _IPV4_MAX

_ASCII_WHITESPACE_OR_CONTROL_RE = re.compile(r"[\x00-\x20\x7f-\x9f\u2028\u2029]")
_PRINTABLE_ASCII_ONLY_RE = re.compile(r"\A[\x21-\x7e]+\Z")
_MALFORMED_PERCENT_RE = re.compile(r"%(?![0-9a-fA-F]{2})")
_SMUGGLED_CONTROL_PERCENT_RE = re.compile(r"%(?:25)*(?:00|0[aAdD])", re.IGNORECASE)
_URL_SCHEME_RE = re.compile(r"\A([a-zA-Z][a-zA-Z0-9+.-]*):(.*)\Z", re.DOTALL)
_DNS_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_IPV6_GROUP_RE = re.compile(r"\A[0-9a-fA-F]{1,4}\Z")
_PORT_DIGITS_RE = re.compile(r"\A[0-9]{1,5}\Z")
_IPV4_HEX_PART_RE = re.compile(r"\A0[xX][0-9a-fA-F]+\Z")
_IPV4_OCTAL_PART_RE = re.compile(r"\A0[0-7]+\Z")
_IPV4_DEC_PART_RE = re.compile(r"\A(?:0|[1-9][0-9]*)\Z")
_IPV4_STRICT_OCTET_RE = re.compile(r"\A(?:0|[1-9][0-9]{0,2})\Z")
_MALFORMED_IPV4_PART_RE = re.compile(r"\A(?:0[xX][0-9a-fA-F]*|[0-9]+)\Z")
_ENCODED_AT_RE = re.compile(r"%40", re.IGNORECASE)


@dataclass(frozen=True)
class ParsedIpAddress:
    version: Literal[4, 6]
    canonical: str
    value: int
    zone_id: str | None = None
    mapped_ipv4: str | None = None
    mapped_ipv4_value: int | None = None


@dataclass(frozen=True)
class ParsedCidr:
    raw: str
    version: Literal[4, 6]
    prefix_length: int
    network: int
    mask: int


@dataclass(frozen=True)
class IpCheckOptions:
    allow_private_networks: bool = False
    blocked_cidrs: tuple[str, ...] = ()


@dataclass(frozen=True)
class IpCheckResult:
    allowed: bool
    parsed: ParsedIpAddress | None = None
    category: IpBlockCategory | None = None
    rule_id: str | None = None
    matched_cidr: str | None = None


@dataclass(frozen=True)
class OutboundUrlPolicy:
    allowed_domains: tuple[str, ...] = ()
    allowed_protocols: tuple[str, ...] = DEFAULT_ALLOWED_PROTOCOLS
    allowed_ports: tuple[int, ...] | None = None
    blocked_hosts: tuple[str, ...] = ()
    blocked_cidrs: tuple[str, ...] = ()
    allow_private_networks: bool = False
    max_redirects: int | float = DEFAULT_MAX_REDIRECTS
    allow_https_downgrade: bool = False


@dataclass(frozen=True)
class OutboundUrlCheckResult:
    allowed: bool
    reason: OutboundUrlDenyReason | None = None
    rule_id: str | None = None
    normalized_url: str | None = None
    protocol: str | None = None
    hostname: str | None = None
    port: int | None = None
    is_ip_literal: bool | None = None
    canonical_ip: str | None = None
    blocked_ip: str | None = None
    ssrf_category: IpBlockCategory | None = None


@dataclass(frozen=True)
class RedirectHopInput:
    location: str
    resolved_ips: tuple[str, ...] | None = None


@dataclass(frozen=True)
class RedirectChainCheckResult:
    allowed: bool
    final_url: str | None = None
    hops: tuple[OutboundUrlCheckResult, ...] = ()
    blocked_at_hop: int | None = None
    reason: OutboundUrlDenyReason | None = None
    rule_id: str | None = None


def _coerce_ip_check_options(
    options: IpCheckOptions | Mapping[str, Any] | None,
) -> IpCheckOptions:
    if options is None:
        return IpCheckOptions()
    if isinstance(options, IpCheckOptions):
        return options
    if not isinstance(options, Mapping):
        raise TypeError("mcp-cordon: IpCheckOptions must be a dataclass or mapping.")
    allow_priv = bool(
        options.get("allow_private_networks", options.get("allowPrivateNetworks", False))
    )
    raw_cidrs = options.get("blocked_cidrs", options.get("blockedCidrs")) or ()
    return IpCheckOptions(
        allow_private_networks=allow_priv,
        blocked_cidrs=tuple(str(c) for c in raw_cidrs),
    )


def _coerce_outbound_url_policy(
    policy: OutboundUrlPolicy | Mapping[str, Any] | None,
) -> OutboundUrlPolicy:
    if policy is None:
        return OutboundUrlPolicy()
    if isinstance(policy, OutboundUrlPolicy):
        return policy
    if not isinstance(policy, Mapping):
        raise TypeError("mcp-cordon: OutboundUrlPolicy must be a dataclass or mapping.")

    raw_domains = policy.get("allowed_domains", policy.get("allowedDomains")) or ()
    raw_protocols = policy.get("allowed_protocols", policy.get("allowedProtocols"))
    raw_ports = policy.get("allowed_ports", policy.get("allowedPorts"))
    raw_blocked_hosts = policy.get("blocked_hosts", policy.get("blockedHosts")) or ()
    raw_blocked_cidrs = policy.get("blocked_cidrs", policy.get("blockedCidrs")) or ()
    allow_priv = bool(
        policy.get("allow_private_networks", policy.get("allowPrivateNetworks", False))
    )
    raw_max_redirects = policy.get(
        "max_redirects", policy.get("maxRedirects", DEFAULT_MAX_REDIRECTS)
    )
    max_redirects: int | float
    if isinstance(raw_max_redirects, bool) or not isinstance(
        raw_max_redirects, (int, float)
    ):
        max_redirects = -1
    else:
        max_redirects = raw_max_redirects
    allow_downgrade = bool(
        policy.get("allow_https_downgrade", policy.get("allowHttpsDowngrade", False))
    )

    return OutboundUrlPolicy(
        allowed_domains=tuple(str(d) for d in raw_domains),
        allowed_protocols=(
            tuple(str(p) for p in raw_protocols)
            if raw_protocols is not None
            else DEFAULT_ALLOWED_PROTOCOLS
        ),
        allowed_ports=(
            tuple(int(p) for p in raw_ports) if raw_ports is not None else None
        ),
        blocked_hosts=tuple(str(h) for h in raw_blocked_hosts),
        blocked_cidrs=tuple(str(c) for c in raw_blocked_cidrs),
        allow_private_networks=allow_priv,
        max_redirects=max_redirects,
        allow_https_downgrade=allow_downgrade,
    )


def _format_ipv4(val: int) -> str:
    return f"{(val >> 24) & 0xFF}.{(val >> 16) & 0xFF}.{(val >> 8) & 0xFF}.{val & 0xFF}"


def _format_ipv6_canonical(val: int) -> str:
    if (val & _IPV4_MAPPED_MASK) == _IPV4_MAPPED_PREFIX:
        return f"::ffff:{_format_ipv4(val & _IPV4_MAX)}"

    groups = [(val >> shift) & 0xFFFF for shift in range(112, -1, -16)]

    best_start = -1
    best_len = 0
    cur_start = -1
    cur_len = 0
    for idx, grp in enumerate(groups):
        if grp == 0:
            if cur_start == -1:
                cur_start = idx
                cur_len = 1
            else:
                cur_len += 1
            if cur_len > best_len:
                best_start = cur_start
                best_len = cur_len
        else:
            cur_start = -1
            cur_len = 0

    if best_len < 2:
        return ":".join(f"{g:x}" for g in groups)

    left = ":".join(f"{g:x}" for g in groups[:best_start])
    right = ":".join(f"{g:x}" for g in groups[best_start + best_len :])
    return f"{left}::{right}"


def _parse_ipv4_part(part: str) -> int | None:
    if not part or len(part) > 64:
        return None
    if _IPV4_HEX_PART_RE.match(part):
        significant = part[2:].lstrip("0")
        if len(significant) > 8:
            return None
        return int(significant, 16) if significant else 0
    if _IPV4_OCTAL_PART_RE.match(part):
        significant = part.lstrip("0")
        if len(significant) > 11:
            return None
        return int(significant, 8) if significant else 0
    if _IPV4_DEC_PART_RE.match(part):
        if len(part) > 10:
            return None
        return int(part, 10)
    return None


def _parse_ipv4_strict_quad(text: str) -> int | None:
    parts = text.split(".")
    if len(parts) != 4:
        return None
    val = 0
    for part in parts:
        if not _IPV4_STRICT_OCTET_RE.match(part):
            return None
        num = int(part, 10)
        if num > 255:
            return None
        val = (val << 8) | num
    return val


def _parse_ipv4_legacy(text: str) -> ParsedIpAddress | None:
    if not text or text.startswith(".") or text.endswith("."):
        return None
    parts = text.split(".")
    if not (1 <= len(parts) <= 4):
        return None

    nums: list[int] = []
    for part in parts:
        parsed = _parse_ipv4_part(part)
        if parsed is None:
            return None
        nums.append(parsed)

    if len(nums) == 1:
        if nums[0] > _IPV4_MAX:
            return None
        value = nums[0]
    elif len(nums) == 2:
        if nums[0] > 255 or nums[1] > 0xFFFFFF:
            return None
        value = (nums[0] << 24) | nums[1]
    elif len(nums) == 3:
        if nums[0] > 255 or nums[1] > 255 or nums[2] > 0xFFFF:
            return None
        value = (nums[0] << 24) | (nums[1] << 16) | nums[2]
    else:
        if any(n > 255 for n in nums):
            return None
        value = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]

    return ParsedIpAddress(
        version=4,
        canonical=_format_ipv4(value),
        value=value,
    )


def _looks_like_malformed_ipv4(host: str) -> bool:
    if not host or ":" in host:
        return False
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return False
    return all(_MALFORMED_IPV4_PART_RE.match(p) is not None for p in parts)


def _parse_ipv6(text: str) -> ParsedIpAddress | None:
    body = text
    if body.startswith("[") or body.endswith("]"):
        if not (body.startswith("[") and body.endswith("]")):
            return None
        body = body[1:-1]

    if not body or ":" not in body:
        return None

    zone_id: str | None = None
    if "%" in body:
        body, raw_zone = body.split("%", 1)
        if not raw_zone or _ASCII_WHITESPACE_OR_CONTROL_RE.search(raw_zone):
            return None
        zone_id = raw_zone[2:] if len(raw_zone) > 2 and raw_zone[:2] == "25" else raw_zone
        if not zone_id:
            return None

    if "." in body:
        last_colon = body.rfind(":")
        if last_colon == -1:
            return None
        ipv4_suffix = body[last_colon + 1 :]
        v4_val = _parse_ipv4_strict_quad(ipv4_suffix)
        if v4_val is None:
            return None
        hi = f"{(v4_val >> 16) & 0xFFFF:x}"
        lo = f"{v4_val & 0xFFFF:x}"
        body = f"{body[: last_colon + 1]}{hi}:{lo}"

    dc_parts = body.split("::")
    if len(dc_parts) > 2:
        return None

    if len(dc_parts) == 2:
        left = dc_parts[0].split(":") if dc_parts[0] else []
        right = dc_parts[1].split(":") if dc_parts[1] else []
        missing = 8 - (len(left) + len(right))
        if missing < 1:
            return None
        groups = [*left, *(["0"] * missing), *right]
    else:
        groups = body.split(":")
        if len(groups) != 8:
            return None

    value = 0
    for grp in groups:
        if not _IPV6_GROUP_RE.match(grp):
            return None
        value = (value << 16) | int(grp, 16)

    is_mapped = (value & _IPV4_MAPPED_MASK) == _IPV4_MAPPED_PREFIX
    mapped_v4_val = (value & _IPV4_MAX) if is_mapped else None
    mapped_v4 = _format_ipv4(mapped_v4_val) if mapped_v4_val is not None else None

    return ParsedIpAddress(
        version=6,
        canonical=_format_ipv6_canonical(value),
        value=value,
        zone_id=zone_id,
        mapped_ipv4=mapped_v4,
        mapped_ipv4_value=mapped_v4_val,
    )


def parse_ip_address(ip_input: str) -> ParsedIpAddress | None:
    """Parse and normalize IPv4 (decimal/hex/octal/short) or IPv6 (full/compressed/mapped/zone-ID)."""
    if (
        not isinstance(ip_input, str)
        or not ip_input
        or _ASCII_WHITESPACE_OR_CONTROL_RE.search(ip_input)
    ):
        return None
    if ":" in ip_input or ip_input.startswith("[") or ip_input.endswith("]"):
        return _parse_ipv6(ip_input)
    return _parse_ipv4_legacy(ip_input)


def parse_cidr(cidr_input: str) -> ParsedCidr:
    """Parse an IPv4 or IPv6 CIDR range (or bare IP treated as /32 or /128)."""
    if not isinstance(cidr_input, str) or not cidr_input.strip():
        raise ValueError(f"mcp-cordon: invalid CIDR {cidr_input!r}")
    trimmed = cidr_input.strip()
    if "/" in trimmed:
        ip_part, prefix_part = trimmed.split("/", 1)
    else:
        ip_part, prefix_part = trimmed, None

    parsed_ip = parse_ip_address(ip_part)
    if parsed_ip is None or parsed_ip.zone_id is not None:
        raise ValueError(f"mcp-cordon: invalid IP in CIDR {cidr_input!r}")

    total_bits = 32 if parsed_ip.version == 4 else 128
    if prefix_part is not None:
        if not re.match(r"\A[0-9]{1,3}\Z", prefix_part):
            raise ValueError(f"mcp-cordon: invalid prefix length in CIDR {cidr_input!r}")
        prefix_len = int(prefix_part, 10)
        if prefix_len < 0 or prefix_len > total_bits:
            raise ValueError(
                f"mcp-cordon: prefix length out of range in CIDR {cidr_input!r}"
            )
    else:
        prefix_len = total_bits

    all_ones = _IPV4_MAX if parsed_ip.version == 4 else _IPV6_MAX
    host_bits = total_bits - prefix_len
    mask = 0 if prefix_len == 0 else all_ones ^ ((1 << host_bits) - 1)

    return ParsedCidr(
        raw=f"{parsed_ip.canonical}/{prefix_len}",
        version=parsed_ip.version,
        prefix_length=prefix_len,
        network=parsed_ip.value & mask,
        mask=mask,
    )


def _ip_value_matches_cidr(value: int, version: Literal[4, 6], cidr: ParsedCidr) -> bool:
    return cidr.version == version and (value & cidr.mask) == cidr.network


_DEFAULT_BLOCKED_IPV4_CIDRS: tuple[tuple[ParsedCidr, IpBlockCategory], ...] = (
    (parse_cidr("0.0.0.0/8"), "unspecified"),
    (parse_cidr("10.0.0.0/8"), "private"),
    (parse_cidr("100.64.0.0/10"), "cgnat"),
    (parse_cidr("127.0.0.0/8"), "loopback"),
    (parse_cidr("169.254.0.0/16"), "link_local"),
    (parse_cidr("172.16.0.0/12"), "private"),
    (parse_cidr("192.0.0.0/24"), "reserved"),
    (parse_cidr("192.0.2.0/24"), "reserved"),
    (parse_cidr("192.88.99.0/24"), "reserved"),
    (parse_cidr("192.168.0.0/16"), "private"),
    (parse_cidr("198.18.0.0/15"), "reserved"),
    (parse_cidr("198.51.100.0/24"), "reserved"),
    (parse_cidr("203.0.113.0/24"), "reserved"),
    (parse_cidr("224.0.0.0/4"), "multicast"),
    (parse_cidr("240.0.0.0/4"), "reserved"),
)

_DEFAULT_BLOCKED_IPV6_CIDRS: tuple[tuple[ParsedCidr, IpBlockCategory], ...] = (
    (parse_cidr("::/128"), "unspecified"),
    (parse_cidr("::1/128"), "loopback"),
    (parse_cidr("::/96"), "reserved"),
    (parse_cidr("::ffff:0:0:0/96"), "reserved"),
    (parse_cidr("64:ff9b::/96"), "reserved"),
    (parse_cidr("64:ff9b:1::/48"), "reserved"),
    (parse_cidr("100::/64"), "reserved"),
    (parse_cidr("2001::/32"), "reserved"),
    (parse_cidr("2001:2::/48"), "reserved"),
    (parse_cidr("2001:10::/28"), "reserved"),
    (parse_cidr("2001:20::/28"), "reserved"),
    (parse_cidr("2001:db8::/32"), "reserved"),
    (parse_cidr("2002::/16"), "reserved"),
    (parse_cidr("3fff::/20"), "reserved"),
    (parse_cidr("5f00::/16"), "reserved"),
    (parse_cidr("fc00::/7"), "private"),
    (parse_cidr("fe80::/10"), "link_local"),
    (parse_cidr("fec0::/10"), "private"),
    (parse_cidr("ff00::/8"), "multicast"),
)

_IPV6_GLOBAL_UNICAST_CIDR = parse_cidr("2000::/3")


def check_ip_address(
    ip_input: str,
    options: IpCheckOptions | Mapping[str, Any] | None = None,
) -> IpCheckResult:
    """Check an IP literal against default SSRF block ranges and optional custom CIDRs."""
    opts = _coerce_ip_check_options(options)
    parsed = parse_ip_address(ip_input)
    if parsed is None:
        return IpCheckResult(allowed=False, rule_id="egress_invalid_ip")

    custom_cidrs = tuple(parse_cidr(c) for c in opts.blocked_cidrs)
    for cidr in custom_cidrs:
        if _ip_value_matches_cidr(parsed.value, parsed.version, cidr) or (
            parsed.mapped_ipv4_value is not None
            and _ip_value_matches_cidr(parsed.mapped_ipv4_value, 4, cidr)
        ):
            return IpCheckResult(
                allowed=False,
                parsed=parsed,
                category="custom_blocked_cidr",
                rule_id=f"egress_blocked_cidr:{cidr.raw}",
                matched_cidr=cidr.raw,
            )

    if opts.allow_private_networks:
        return IpCheckResult(allowed=True, parsed=parsed)

    if parsed.version == 4:
        for cidr, category in _DEFAULT_BLOCKED_IPV4_CIDRS:
            if _ip_value_matches_cidr(parsed.value, 4, cidr):
                return IpCheckResult(
                    allowed=False,
                    parsed=parsed,
                    category=category,
                    rule_id=f"egress_ssrf_{category}:{cidr.raw}",
                    matched_cidr=cidr.raw,
                )
        return IpCheckResult(allowed=True, parsed=parsed)

    if parsed.mapped_ipv4_value is not None:
        for cidr, category in _DEFAULT_BLOCKED_IPV4_CIDRS:
            if _ip_value_matches_cidr(parsed.mapped_ipv4_value, 4, cidr):
                return IpCheckResult(
                    allowed=False,
                    parsed=parsed,
                    category=category,
                    rule_id=f"egress_ssrf_{category}:{cidr.raw}",
                    matched_cidr=cidr.raw,
                )
        return IpCheckResult(allowed=True, parsed=parsed)

    for cidr, category in _DEFAULT_BLOCKED_IPV6_CIDRS:
        if _ip_value_matches_cidr(parsed.value, 6, cidr):
            return IpCheckResult(
                allowed=False,
                parsed=parsed,
                category=category,
                rule_id=f"egress_ssrf_{category}:{cidr.raw}",
                matched_cidr=cidr.raw,
            )

    if not _ip_value_matches_cidr(parsed.value, 6, _IPV6_GLOBAL_UNICAST_CIDR):
        return IpCheckResult(
            allowed=False,
            parsed=parsed,
            category="reserved",
            rule_id="egress_ssrf_reserved:non_global_ipv6",
        )

    return IpCheckResult(allowed=True, parsed=parsed)


def _is_default_blocked_hostname(host_lower: str) -> str | None:
    stripped = host_lower.rstrip(".")
    if not stripped:
        return None
    if stripped in _DEFAULT_BLOCKED_EXACT_HOSTS:
        return stripped
    for suffix in _DEFAULT_BLOCKED_HOST_SUFFIXES:
        if stripped.endswith(suffix) and len(stripped) > len(suffix):
            return f"*{suffix}"
    return None


def _normalize_host_pattern(pattern: str) -> str | None:
    trimmed = pattern.strip().lower()
    if not trimmed or _ASCII_WHITESPACE_OR_CONTROL_RE.search(trimmed):
        return None
    if trimmed.startswith("[") and trimmed.endswith("]"):
        parsed = parse_ip_address(trimmed)
        return parsed.canonical if parsed is not None else None
    if trimmed in ("*", "*.", "**"):
        return None
    if trimmed.startswith("*."):
        suffix = trimmed[2:]
        if (
            not suffix
            or "*" in suffix
            or suffix.startswith(".")
            or suffix.endswith(".")
            or ".." in suffix
        ):
            return None
        return f"*.{suffix}"
    if "*" in trimmed:
        return None
    as_ip = parse_ip_address(trimmed)
    if as_ip is not None:
        return as_ip.canonical
    if trimmed.startswith(".") or trimmed.endswith(".") or ".." in trimmed:
        return None
    return trimmed


def _host_matches_pattern(normalized_host: str, raw_pattern: str) -> bool:
    pattern = _normalize_host_pattern(raw_pattern)
    if pattern is None:
        return False
    if pattern.startswith("*."):
        suffix = pattern[1:]  # '.example.com'
        return normalized_host.endswith(suffix) and len(normalized_host) > len(suffix)
    return normalized_host == pattern


def _normalize_protocol_set(protocols: Sequence[str] | None) -> set[str]:
    src = protocols if protocols else DEFAULT_ALLOWED_PROTOCOLS
    out: set[str] = set()
    for p in src:
        clean = p.strip().lower()
        if not clean:
            continue
        out.add(clean if clean.endswith(":") else f"{clean}:")
    return out


def _is_valid_dns_hostname(host_lower: str) -> bool:
    if not host_lower or len(host_lower) > 253:
        return False
    if host_lower.startswith(".") or host_lower.endswith(".") or ".." in host_lower:
        return False
    return all(_DNS_LABEL_RE.match(label) is not None for label in host_lower.split("."))


def _format_normalized_url(
    protocol: str,
    normalized_host: str,
    is_ipv6: bool,
    port: int,
    rest: str,
) -> str:
    host_part = f"[{normalized_host}]" if is_ipv6 else normalized_host
    default_port = _PROTOCOL_DEFAULT_PORTS.get(protocol)
    port_part = "" if default_port == port else f":{port}"
    path_part = "/" if rest == "" else (rest if rest.startswith("/") else f"/{rest}")
    return f"{protocol}//{host_part}{port_part}{path_part}"


def check_outbound_url(
    raw_url: str,
    policy: OutboundUrlPolicy | Mapping[str, Any] | None = None,
) -> OutboundUrlCheckResult:
    """Evaluate an outbound URL against deny-by-default allowlist, protocol/port, hygiene, and SSRF checks."""
    pol = _coerce_outbound_url_policy(policy)

    if not isinstance(raw_url, str) or len(raw_url) == 0:
        return OutboundUrlCheckResult(
            allowed=False, reason="invalid_url", rule_id="egress_invalid_url"
        )

    if _ASCII_WHITESPACE_OR_CONTROL_RE.search(raw_url) or "\\" in raw_url:
        return OutboundUrlCheckResult(
            allowed=False, reason="invalid_url", rule_id="egress_invalid_url"
        )

    if _MALFORMED_PERCENT_RE.search(raw_url) or _SMUGGLED_CONTROL_PERCENT_RE.search(
        raw_url
    ):
        return OutboundUrlCheckResult(
            allowed=False,
            reason="encoding_smuggling",
            rule_id="egress_encoding_smuggling",
        )

    scheme_match = _URL_SCHEME_RE.match(raw_url)
    if not scheme_match:
        return OutboundUrlCheckResult(
            allowed=False, reason="invalid_url", rule_id="egress_invalid_url"
        )

    protocol = f"{scheme_match.group(1).lower()}:"
    after_scheme = scheme_match.group(2)
    allowed_protocols = _normalize_protocol_set(pol.allowed_protocols)
    if protocol not in allowed_protocols:
        return OutboundUrlCheckResult(
            allowed=False,
            reason="protocol_not_allowed",
            rule_id=f"egress_protocol_not_allowed:{protocol}",
            protocol=protocol,
        )

    if not after_scheme.startswith("//"):
        return OutboundUrlCheckResult(
            allowed=False,
            reason="invalid_url",
            rule_id="egress_invalid_url",
            protocol=protocol,
        )

    after_slashes = after_scheme[2:]
    authority_end = len(after_slashes)
    for idx, ch in enumerate(after_slashes):
        if ch in "/?#":
            authority_end = idx
            break
    raw_authority = after_slashes[:authority_end]
    rest = after_slashes[authority_end:]

    if not raw_authority:
        return OutboundUrlCheckResult(
            allowed=False,
            reason="invalid_host",
            rule_id="egress_empty_host",
            protocol=protocol,
        )

    if not _PRINTABLE_ASCII_ONLY_RE.match(raw_authority):
        return OutboundUrlCheckResult(
            allowed=False,
            reason="invalid_host",
            rule_id="egress_non_ascii_host",
            protocol=protocol,
        )

    if "@" in raw_authority or _ENCODED_AT_RE.search(raw_authority):
        return OutboundUrlCheckResult(
            allowed=False,
            reason="userinfo_not_allowed",
            rule_id="egress_userinfo_not_allowed",
            protocol=protocol,
        )

    raw_host: str
    raw_port: str | None = None
    is_bracketed_ipv6 = False

    if raw_authority.startswith("["):
        close_idx = raw_authority.find("]")
        if close_idx == -1:
            return OutboundUrlCheckResult(
                allowed=False,
                reason="invalid_host",
                rule_id="egress_invalid_host",
                protocol=protocol,
            )
        raw_host = raw_authority[: close_idx + 1]
        is_bracketed_ipv6 = True
        remainder = raw_authority[close_idx + 1 :]
        if remainder:
            if not remainder.startswith(":"):
                return OutboundUrlCheckResult(
                    allowed=False,
                    reason="invalid_host",
                    rule_id="egress_invalid_host",
                    protocol=protocol,
                )
            raw_port = remainder[1:]
    else:
        if "[" in raw_authority or "]" in raw_authority:
            return OutboundUrlCheckResult(
                allowed=False,
                reason="invalid_host",
                rule_id="egress_invalid_host",
                protocol=protocol,
            )
        colon_count = raw_authority.count(":")
        if colon_count > 1:
            return OutboundUrlCheckResult(
                allowed=False,
                reason="invalid_host",
                rule_id="egress_invalid_host",
                protocol=protocol,
            )
        if colon_count == 1:
            raw_host, raw_port = raw_authority.split(":", 1)
        else:
            raw_host = raw_authority

        if "%" in raw_host or (raw_port is not None and "%" in raw_port):
            return OutboundUrlCheckResult(
                allowed=False,
                reason="encoding_smuggling",
                rule_id="egress_encoding_smuggling",
                protocol=protocol,
            )

    if not raw_host:
        return OutboundUrlCheckResult(
            allowed=False,
            reason="invalid_host",
            rule_id="egress_empty_host",
            protocol=protocol,
        )

    if raw_port is not None:
        if not _PORT_DIGITS_RE.match(raw_port):
            return OutboundUrlCheckResult(
                allowed=False,
                reason="invalid_url",
                rule_id="egress_invalid_port",
                protocol=protocol,
            )
        effective_port = int(raw_port, 10)
        if effective_port < 1 or effective_port > 65535:
            return OutboundUrlCheckResult(
                allowed=False,
                reason="invalid_url",
                rule_id="egress_invalid_port",
                protocol=protocol,
            )
    else:
        default_port = _PROTOCOL_DEFAULT_PORTS.get(protocol)
        if default_port is None:
            return OutboundUrlCheckResult(
                allowed=False,
                reason="port_not_allowed",
                rule_id="egress_port_required",
                protocol=protocol,
            )
        effective_port = default_port

    normalized_host: str
    is_ip_literal = False
    canonical_ip: str | None = None

    if is_bracketed_ipv6:
        ip_check = check_ip_address(
            raw_host,
            IpCheckOptions(
                allow_private_networks=pol.allow_private_networks,
                blocked_cidrs=pol.blocked_cidrs,
            ),
        )
        if ip_check.parsed is None:
            return OutboundUrlCheckResult(
                allowed=False,
                reason="invalid_host",
                rule_id="egress_invalid_ipv6",
                protocol=protocol,
            )
        if not ip_check.allowed:
            return OutboundUrlCheckResult(
                allowed=False,
                reason="ssrf_blocked",
                rule_id=ip_check.rule_id or "egress_ssrf_blocked",
                protocol=protocol,
                hostname=ip_check.parsed.canonical,
                port=effective_port,
                is_ip_literal=True,
                canonical_ip=ip_check.parsed.canonical,
                blocked_ip=ip_check.parsed.canonical,
                ssrf_category=ip_check.category,
            )
        if ip_check.parsed.zone_id is not None:
            return OutboundUrlCheckResult(
                allowed=False,
                reason="invalid_host",
                rule_id="egress_ipv6_zone_id_not_allowed",
                protocol=protocol,
                hostname=ip_check.parsed.canonical,
            )
        normalized_host = ip_check.parsed.canonical
        is_ip_literal = True
        canonical_ip = ip_check.parsed.canonical
    else:
        host_lower = raw_host.lower()
        dot_stripped = host_lower.rstrip(".")

        if not pol.allow_private_networks:
            blocked_name = _is_default_blocked_hostname(dot_stripped)
            if blocked_name is not None:
                return OutboundUrlCheckResult(
                    allowed=False,
                    reason="ssrf_blocked",
                    rule_id=f"egress_ssrf_hostname:{blocked_name}",
                    protocol=protocol,
                    hostname=dot_stripped,
                    port=effective_port,
                )

        stripped_ip = parse_ip_address(dot_stripped)
        if stripped_ip is not None and stripped_ip.version == 4:
            ip_check = check_ip_address(
                dot_stripped,
                IpCheckOptions(
                    allow_private_networks=pol.allow_private_networks,
                    blocked_cidrs=pol.blocked_cidrs,
                ),
            )
            if not ip_check.allowed:
                return OutboundUrlCheckResult(
                    allowed=False,
                    reason="ssrf_blocked",
                    rule_id=ip_check.rule_id or "egress_ssrf_blocked",
                    protocol=protocol,
                    hostname=stripped_ip.canonical,
                    port=effective_port,
                    is_ip_literal=True,
                    canonical_ip=stripped_ip.canonical,
                    blocked_ip=stripped_ip.canonical,
                    ssrf_category=ip_check.category,
                )
            if host_lower != dot_stripped:
                return OutboundUrlCheckResult(
                    allowed=False,
                    reason="invalid_host",
                    rule_id="egress_trailing_dot_host",
                    protocol=protocol,
                    hostname=host_lower,
                )
            normalized_host = stripped_ip.canonical
            is_ip_literal = True
            canonical_ip = stripped_ip.canonical
        else:
            if (
                host_lower.startswith(".")
                or host_lower.endswith(".")
                or ".." in host_lower
            ):
                return OutboundUrlCheckResult(
                    allowed=False,
                    reason="invalid_host",
                    rule_id="egress_invalid_host",
                    protocol=protocol,
                    hostname=host_lower,
                )
            if _looks_like_malformed_ipv4(host_lower) or not _is_valid_dns_hostname(
                host_lower
            ):
                return OutboundUrlCheckResult(
                    allowed=False,
                    reason="invalid_host",
                    rule_id="egress_invalid_host",
                    protocol=protocol,
                    hostname=host_lower,
                )
            normalized_host = host_lower

    for pattern in pol.blocked_hosts:
        if _host_matches_pattern(normalized_host, pattern):
            return OutboundUrlCheckResult(
                allowed=False,
                reason="host_blocked",
                rule_id=f"egress_host_blocked:{pattern}",
                protocol=protocol,
                hostname=normalized_host,
                port=effective_port,
                is_ip_literal=is_ip_literal,
                canonical_ip=canonical_ip,
            )

    if pol.allowed_ports is not None and len(pol.allowed_ports) > 0:
        if effective_port not in pol.allowed_ports:
            return OutboundUrlCheckResult(
                allowed=False,
                reason="port_not_allowed",
                rule_id=f"egress_port_not_allowed:{effective_port}",
                protocol=protocol,
                hostname=normalized_host,
                port=effective_port,
                is_ip_literal=is_ip_literal,
                canonical_ip=canonical_ip,
            )
    else:
        expected_default = _PROTOCOL_DEFAULT_PORTS.get(protocol)
        if expected_default is None or effective_port != expected_default:
            return OutboundUrlCheckResult(
                allowed=False,
                reason="port_not_allowed",
                rule_id=f"egress_port_not_allowed:{effective_port}",
                protocol=protocol,
                hostname=normalized_host,
                port=effective_port,
                is_ip_literal=is_ip_literal,
                canonical_ip=canonical_ip,
            )

    if not pol.allowed_domains:
        return OutboundUrlCheckResult(
            allowed=False,
            reason="domain_not_allowed",
            rule_id="egress_allowlist_empty",
            protocol=protocol,
            hostname=normalized_host,
            port=effective_port,
            is_ip_literal=is_ip_literal,
            canonical_ip=canonical_ip,
        )

    if not any(
        _host_matches_pattern(normalized_host, pat) for pat in pol.allowed_domains
    ):
        return OutboundUrlCheckResult(
            allowed=False,
            reason="domain_not_allowed",
            rule_id="egress_domain_not_allowed",
            protocol=protocol,
            hostname=normalized_host,
            port=effective_port,
            is_ip_literal=is_ip_literal,
            canonical_ip=canonical_ip,
        )

    return OutboundUrlCheckResult(
        allowed=True,
        normalized_url=_format_normalized_url(
            protocol, normalized_host, is_bracketed_ipv6, effective_port, rest
        ),
        protocol=protocol,
        hostname=normalized_host,
        port=effective_port,
        is_ip_literal=is_ip_literal,
        canonical_ip=canonical_ip,
    )


def validate_resolved_addresses(
    raw_url: str,
    resolved_ips: Sequence[str],
    policy: OutboundUrlPolicy | Mapping[str, Any] | None = None,
) -> OutboundUrlCheckResult:
    """Validate an outbound URL together with DNS-resolved IPs (fails closed on empty/private/invalid IPs)."""
    pol = _coerce_outbound_url_policy(policy)
    url_res = check_outbound_url(raw_url, pol)
    if not url_res.allowed:
        return url_res

    if isinstance(resolved_ips, (str, bytes, bytearray)):
        return OutboundUrlCheckResult(
            allowed=False,
            reason="invalid_ip",
            rule_id="egress_invalid_resolved_ips_type",
            protocol=url_res.protocol,
            hostname=url_res.hostname,
            port=url_res.port,
        )

    if not resolved_ips:
        return OutboundUrlCheckResult(
            allowed=False,
            reason="dns_resolution_empty",
            rule_id="egress_dns_resolution_empty",
            protocol=url_res.protocol,
            hostname=url_res.hostname,
            port=url_res.port,
        )

    ip_opts = IpCheckOptions(
        allow_private_networks=pol.allow_private_networks,
        blocked_cidrs=pol.blocked_cidrs,
    )
    for ip in resolved_ips:
        ip_check = check_ip_address(ip, ip_opts)
        if ip_check.parsed is None:
            return OutboundUrlCheckResult(
                allowed=False,
                reason="invalid_ip",
                rule_id="egress_invalid_resolved_ip",
                protocol=url_res.protocol,
                hostname=url_res.hostname,
                port=url_res.port,
            )
        if not ip_check.allowed:
            return OutboundUrlCheckResult(
                allowed=False,
                reason="ssrf_blocked",
                rule_id=f"egress_dns_{ip_check.rule_id or 'ssrf_blocked'}",
                protocol=url_res.protocol,
                hostname=url_res.hostname,
                port=url_res.port,
                blocked_ip=ip_check.parsed.canonical,
                ssrf_category=ip_check.category,
            )
        if ip_check.parsed.zone_id is not None:
            return OutboundUrlCheckResult(
                allowed=False,
                reason="invalid_ip",
                rule_id="egress_resolved_ip_zone_id_not_allowed",
                protocol=url_res.protocol,
                hostname=url_res.hostname,
                port=url_res.port,
            )

    return url_res


def _resolve_relative_path(base_path: str, relative_path: str) -> str:
    if relative_path.startswith("/"):
        merged = relative_path
    else:
        last_slash = base_path.rfind("/")
        base_dir = "/" if last_slash == -1 else base_path[: last_slash + 1]
        merged = f"{base_dir}{relative_path}"

    trailing_slash = (
        merged.endswith("/") or merged.endswith("/.") or merged.endswith("/..")
    )
    output: list[str] = []
    for seg in merged.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if output:
                output.pop()
        else:
            output.append(seg)

    joined = "/" + "/".join(output)
    return f"{joined}/" if trailing_slash and not joined.endswith("/") else joined


def _resolve_location_header(current_normalized_url: str, location: str) -> str | None:
    if (
        not isinstance(location, str)
        or not location
        or _ASCII_WHITESPACE_OR_CONTROL_RE.search(location)
        or "\\" in location
    ):
        return None

    if _URL_SCHEME_RE.match(location):
        return location

    current_match = _URL_SCHEME_RE.match(current_normalized_url)
    if not current_match:
        return None
    current_protocol = f"{current_match.group(1).lower()}:"
    after_slashes = current_match.group(2)[2:]
    authority_end = len(after_slashes)
    for idx, ch in enumerate(after_slashes):
        if ch in "/?#":
            authority_end = idx
            break
    authority = after_slashes[:authority_end]
    current_rest = after_slashes[authority_end:]

    if location.startswith("//"):
        return f"{current_protocol}{location}"

    path_end = len(current_rest)
    for idx, ch in enumerate(current_rest):
        if ch in "?#":
            path_end = idx
            break
    current_path = current_rest[:path_end] or "/"

    if location.startswith("?"):
        return f"{current_protocol}//{authority}{current_path}{location}"
    if location.startswith("#"):
        hash_idx = current_rest.find("#")
        without_hash = current_rest if hash_idx == -1 else current_rest[:hash_idx]
        return f"{current_protocol}//{authority}{without_hash or '/'}{location}"

    loc_path_end = len(location)
    for idx, ch in enumerate(location):
        if ch in "?#":
            loc_path_end = idx
            break
    loc_path = location[:loc_path_end]
    loc_suffix = location[loc_path_end:]
    resolved_path = _resolve_relative_path(current_path, loc_path)
    return f"{current_protocol}//{authority}{resolved_path}{loc_suffix}"


def validate_redirect_hop(
    current_url: str,
    location_header: Any,
    policy: OutboundUrlPolicy | Mapping[str, Any] | None = None,
    *,
    hop_index: int = 0,
    resolved_ips: Sequence[str] | None = None,
    visited_urls: AbstractSet[str] | None = None,
) -> OutboundUrlCheckResult:
    """Validate a single HTTP redirect hop resolved against current_url."""
    pol = _coerce_outbound_url_policy(policy)
    if (
        isinstance(pol.max_redirects, bool)
        or not isinstance(pol.max_redirects, (int, float))
        or not math.isfinite(pol.max_redirects)
        or pol.max_redirects < 0
    ):
        return OutboundUrlCheckResult(
            allowed=False,
            reason="max_redirects_exceeded",
            rule_id="egress_invalid_max_redirects",
        )
    if (
        isinstance(hop_index, bool)
        or not isinstance(hop_index, (int, float))
        or not math.isfinite(hop_index)
        or hop_index < 0
    ):
        return OutboundUrlCheckResult(
            allowed=False,
            reason="max_redirects_exceeded",
            rule_id="egress_invalid_hop_index",
        )
    if hop_index >= pol.max_redirects:
        return OutboundUrlCheckResult(
            allowed=False,
            reason="max_redirects_exceeded",
            rule_id=f"egress_max_redirects_exceeded:{pol.max_redirects}",
        )

    current_check = check_outbound_url(current_url, pol)
    if not current_check.allowed or current_check.normalized_url is None:
        return current_check

    target_url = _resolve_location_header(current_check.normalized_url, location_header)
    if target_url is None:
        return OutboundUrlCheckResult(
            allowed=False,
            reason="invalid_url",
            rule_id="egress_invalid_redirect_location",
        )

    target_check = (
        validate_resolved_addresses(target_url, resolved_ips, pol)
        if resolved_ips is not None
        else check_outbound_url(target_url, pol)
    )
    if not target_check.allowed:
        return target_check

    if (
        not pol.allow_https_downgrade
        and current_check.protocol == "https:"
        and target_check.protocol == "http:"
    ):
        return OutboundUrlCheckResult(
            allowed=False,
            reason="protocol_downgrade",
            rule_id="egress_https_downgrade_blocked",
            normalized_url=target_check.normalized_url,
            protocol=target_check.protocol,
            hostname=target_check.hostname,
            port=target_check.port,
        )

    if target_check.normalized_url is not None and (
        target_check.normalized_url == current_check.normalized_url
        or (
            visited_urls is not None
            and target_check.normalized_url in visited_urls
        )
    ):
        return OutboundUrlCheckResult(
            allowed=False,
            reason="redirect_loop",
            rule_id="egress_redirect_loop",
            normalized_url=target_check.normalized_url,
            protocol=target_check.protocol,
            hostname=target_check.hostname,
            port=target_check.port,
        )

    return target_check


def validate_redirect_chain(
    initial_url: str,
    redirect_hops: Sequence[str | RedirectHopInput | Mapping[str, Any]],
    policy: OutboundUrlPolicy | Mapping[str, Any] | None = None,
) -> RedirectChainCheckResult:
    """Validate an initial URL and a sequence of redirect hops end-to-end."""
    pol = _coerce_outbound_url_policy(policy)
    initial_check = check_outbound_url(initial_url, pol)
    if not initial_check.allowed or initial_check.normalized_url is None:
        return RedirectChainCheckResult(
            allowed=False,
            hops=(),
            reason=initial_check.reason,
            rule_id=initial_check.rule_id,
        )

    visited: set[str] = {initial_check.normalized_url}
    hops: list[OutboundUrlCheckResult] = []
    current_url = initial_check.normalized_url

    for idx, raw_hop in enumerate(redirect_hops):
        if isinstance(raw_hop, str):
            loc: Any = raw_hop
            hop_ips: Any = None
        elif isinstance(raw_hop, RedirectHopInput):
            loc = raw_hop.location
            hop_ips = raw_hop.resolved_ips
        elif isinstance(raw_hop, Mapping):
            loc = raw_hop.get("location")
            raw_ips = raw_hop.get("resolved_ips", raw_hop.get("resolvedIps"))
            if raw_ips is None:
                hop_ips = None
            elif isinstance(raw_ips, (str, bytes, bytearray)):
                hop_ips = raw_ips
            else:
                hop_ips = tuple(str(x) for x in raw_ips)
        else:
            raise TypeError(
                "mcp-cordon: redirect hop must be a str, RedirectHopInput, or mapping."
            )

        hop_res = validate_redirect_hop(
            current_url,
            loc,
            pol,
            hop_index=idx,
            resolved_ips=hop_ips,
            visited_urls=visited,
        )
        hops.append(hop_res)

        if not hop_res.allowed or hop_res.normalized_url is None:
            return RedirectChainCheckResult(
                allowed=False,
                hops=tuple(hops),
                blocked_at_hop=idx,
                reason=hop_res.reason,
                rule_id=hop_res.rule_id,
            )

        visited.add(hop_res.normalized_url)
        current_url = hop_res.normalized_url

    return RedirectChainCheckResult(
        allowed=True,
        final_url=current_url,
        hops=tuple(hops),
    )
