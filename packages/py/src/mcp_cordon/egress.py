"""Outbound URL policy, SSRF protection, compile-time validation & canonical hashing,
DNS-resolution validation, and redirect-hop checking.

Strictly zero runtime dependencies (pure Python 3 stdlib) and zero network I/O.
"""

from __future__ import annotations

import collections.abc
import dataclasses
import hashlib
import json
import math
import re
import types
import unicodedata
from dataclasses import dataclass, replace
from typing import AbstractSet, Any, Iterable, Literal, Mapping, Sequence

from .recovery import resolve_recovery_hint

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
DEFAULT_MAX_URL_LENGTH = 8192
DEFAULT_MAX_URL_INSPECT_DEPTH = 64
SENSITIVE_TLDS: tuple[str, ...] = (".gov", ".mil", ".edu", ".int")

_MAX_SAFE_POLICY_INT = 9_007_199_254_740_991
_SENSITIVE_TLD_LABELS: frozenset[str] = frozenset({"gov", "mil", "edu", "int"})
_PROTOCOL_PATTERN_RE = re.compile(r"\A[a-zA-Z][a-zA-Z0-9+.-]*:?\Z")
_STRICT_CIDR_PREFIX_RE = re.compile(r"\A(?:0|[1-9][0-9]{0,2})\Z")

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
        "metadata.azure.com",
        "metadata.tencentyun.com",
        "metadata.aliyun.internal",
        "metadata.packet.net",
        "metadata.platformequinix.com",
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
_CONTROL_OR_LINE_BREAK_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_PRINTABLE_ASCII_ONLY_RE = re.compile(r"\A[\x21-\x7e]+\Z")
_MALFORMED_PERCENT_RE = re.compile(r"%(?![0-9a-fA-F]{2})")
_PERCENT_RUN_RE = re.compile(r"(?:%[0-9a-fA-F]{2})+")
_MULTI_PERCENT_RUN_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){2,}")
_ASCII_PERCENT_RE = re.compile(r"%([0-7][0-9a-fA-F])")
_SMUGGLED_CONTROL_PERCENT_RE = re.compile(
    r"%(?:25)*(?:0[0-9a-fA-F]|1[0-9a-fA-F]|7[fF]|c[01]|c2%(?:25)*[89][0-9a-fA-F]|e2%(?:25)*80%(?:25)*a[89])",
    re.IGNORECASE,
)
_URL_SCHEME_RE = re.compile(r"\A([a-zA-Z][a-zA-Z0-9+.-]*):(.*)\Z", re.DOTALL)
_DNS_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_IPV6_GROUP_RE = re.compile(r"\A[0-9a-fA-F]{1,4}\Z")
_PORT_DIGITS_RE = re.compile(r"\A[1-9][0-9]{0,4}\Z")
_HTTP_HEADER_NAME_RE = re.compile(r"\A[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
_HTTP_HEADER_VALUE_RE = re.compile(r"\A[\x20-\x7e]*\Z")
_SENSITIVE_REDIRECT_HEADERS: frozenset[str] = frozenset(
    {"authorization", "proxy-authorization", "cookie", "host"}
)
_PUNYCODE_DISALLOWED_CHAR_RE = re.compile(
    r"[\x00-\x20\x7f-\x9f\u2028\u2029/\\@:?#%[\].\u3002\uff0e\uff61]"
)

_PUNY_BASE = 36
_PUNY_TMIN = 1
_PUNY_TMAX = 26
_PUNY_SKEW = 38
_PUNY_DAMP = 700
_PUNY_INITIAL_BIAS = 72
_PUNY_INITIAL_N = 128
_PUNY_MAX_INT = 0x7FFFFFFF
_UNICODE_MAX_CP = 0x10FFFF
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
    recovery_hint: str | None = None


@dataclass(frozen=True)
class OutboundUrlPolicy:
    allowed_domains: tuple[str, ...] = ()
    allowed_protocols: tuple[str, ...] = DEFAULT_ALLOWED_PROTOCOLS
    allowed_ports: tuple[int, ...] | None = None
    blocked_hosts: tuple[str, ...] = ()
    blocked_cidrs: tuple[str, ...] = ()
    allow_private_networks: bool = False
    block_sensitive_tlds: bool = False
    max_redirects: int | float = DEFAULT_MAX_REDIRECTS
    allow_https_downgrade: bool = False
    allow_relative_redirects: bool = True
    max_url_length: int | float = DEFAULT_MAX_URL_LENGTH


PolicyCompileErrorCode = Literal[
    "invalid_policy",
    "malformed_domain_pattern",
    "malformed_blocked_host",
    "invalid_cidr",
    "invalid_protocol",
    "invalid_port",
    "invalid_max_redirects",
    "invalid_max_url_length",
    "allow_deny_conflict",
    "allow_private_conflict",
    "allow_sensitive_tld_conflict",
]


@dataclass(frozen=True)
class PolicyCompileError:
    code: PolicyCompileErrorCode
    field: str
    message: str
    value: str | None = None
    conflict_with: str | None = None


@dataclass(frozen=True)
class NormalizedOutboundUrlPolicy:
    allowed_domains: tuple[str, ...]
    allowed_protocols: tuple[str, ...]
    allowed_ports: tuple[int, ...] | None
    blocked_hosts: tuple[str, ...]
    blocked_cidrs: tuple[str, ...]
    allow_private_networks: bool
    block_sensitive_tlds: bool
    max_redirects: int
    allow_https_downgrade: bool
    max_url_length: int
    allow_relative_redirects: bool = True


OutboundUrlPolicyInput = (
    OutboundUrlPolicy | NormalizedOutboundUrlPolicy | Mapping[str, Any] | None
)


@dataclass(frozen=True)
class CompiledOutboundPolicyResult:
    ok: bool
    errors: tuple[PolicyCompileError, ...]
    normalized_policy: NormalizedOutboundUrlPolicy | None = None
    canonical_policy_hash: str | None = None


class OutboundPolicyCompileError(ValueError):
    """Raised in strict mode when outbound URL policy compilation fails."""

    def __init__(self, errors: Sequence[PolicyCompileError]) -> None:
        self.code = "MCP_CORDON_POLICY_COMPILE_ERROR"
        self.errors = tuple(errors)
        summary = "; ".join(
            f"[{e.code}] {e.field}: {e.message}" for e in self.errors
        )
        super().__init__(
            f"mcp-cordon: outbound policy compilation failed ({len(self.errors)} error(s)): {summary}"
        )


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
    validated_ips: tuple[str, ...] | None = None
    recovery_hint: str | None = None


@dataclass(frozen=True)
class RedirectHopInput:
    location: str
    resolved_ips: tuple[str, ...] | None = None
    cname_chain: tuple[str, ...] | None = None


@dataclass(frozen=True)
class RedirectChainCheckResult:
    allowed: bool
    final_url: str | None = None
    hops: tuple[OutboundUrlCheckResult, ...] = ()
    blocked_at_hop: int | None = None
    reason: OutboundUrlDenyReason | None = None
    rule_id: str | None = None
    initial_validated_ips: tuple[str, ...] | None = None
    recovery_hint: str | None = None


@dataclass(frozen=True)
class HttpHeaderValidationResult:
    valid: bool
    reason: Literal["invalid_header_name", "invalid_header_value"] | None = None
    rule_id: str | None = None
    header_name: str | None = None
    recovery_hint: str | None = None


@dataclass(frozen=True)
class UrlViolationFinding:
    field_path: str
    reason: OutboundUrlDenyReason | Literal["max_depth_exceeded"]
    rule_id: str
    recovery_hint: str | None = None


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
    policy: OutboundUrlPolicyInput,
) -> OutboundUrlPolicy:
    if policy is None:
        return OutboundUrlPolicy()
    if isinstance(policy, OutboundUrlPolicy):
        return policy
    if isinstance(policy, NormalizedOutboundUrlPolicy):
        return OutboundUrlPolicy(
            allowed_domains=policy.allowed_domains,
            allowed_protocols=policy.allowed_protocols,
            allowed_ports=policy.allowed_ports,
            blocked_hosts=policy.blocked_hosts,
            blocked_cidrs=policy.blocked_cidrs,
            allow_private_networks=policy.allow_private_networks,
            block_sensitive_tlds=policy.block_sensitive_tlds,
            max_redirects=policy.max_redirects,
            allow_https_downgrade=policy.allow_https_downgrade,
            allow_relative_redirects=policy.allow_relative_redirects,
            max_url_length=policy.max_url_length,
        )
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
    block_sensitive = bool(
        policy.get("block_sensitive_tlds", policy.get("blockSensitiveTlds", False))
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
    allow_relative_redirects = bool(
        policy.get(
            "allow_relative_redirects", policy.get("allowRelativeRedirects", True)
        )
    )
    raw_max_url_length = policy.get(
        "max_url_length", policy.get("maxUrlLength", DEFAULT_MAX_URL_LENGTH)
    )
    max_url_length: int | float
    if isinstance(raw_max_url_length, bool) or not isinstance(
        raw_max_url_length, (int, float)
    ):
        max_url_length = -1
    else:
        max_url_length = raw_max_url_length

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
        block_sensitive_tlds=block_sensitive,
        max_redirects=max_redirects,
        allow_https_downgrade=allow_downgrade,
        allow_relative_redirects=allow_relative_redirects,
        max_url_length=max_url_length,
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
        if (
            not raw_zone
            or _ASCII_WHITESPACE_OR_CONTROL_RE.search(raw_zone)
            or not _PRINTABLE_ASCII_ONLY_RE.match(raw_zone)
        ):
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


def _ip_matches_cidr_symmetric(parsed: ParsedIpAddress, cidr: ParsedCidr) -> bool:
    if _ip_value_matches_cidr(parsed.value, parsed.version, cidr):
        return True
    if parsed.mapped_ipv4_value is not None and _ip_value_matches_cidr(
        parsed.mapped_ipv4_value, 4, cidr
    ):
        return True
    if (
        parsed.version == 4
        and cidr.version == 6
        and _ip_value_matches_cidr(_IPV4_MAPPED_PREFIX | parsed.value, 6, cidr)
    ):
        return True
    return False


def _with_ip_recovery_hint(res: IpCheckResult) -> IpCheckResult:
    if res.allowed or res.recovery_hint is not None:
        return res
    return replace(
        res,
        recovery_hint=resolve_recovery_hint(
            category="egress",
            reason="ssrf_blocked" if res.parsed is not None else "invalid_ip",
            rule_id=res.rule_id,
        ),
    )


def _with_url_recovery_hint(res: OutboundUrlCheckResult) -> OutboundUrlCheckResult:
    if res.allowed or res.recovery_hint is not None:
        return res
    return replace(
        res,
        recovery_hint=resolve_recovery_hint(
            category="egress",
            reason=res.reason,
            rule_id=res.rule_id,
        ),
    )


def check_ip_address(
    ip_input: str,
    options: IpCheckOptions | Mapping[str, Any] | None = None,
) -> IpCheckResult:
    """Check an IP literal against default SSRF block ranges and optional custom CIDRs."""
    return _with_ip_recovery_hint(_check_ip_address_core(ip_input, options))


def _check_ip_address_core(
    ip_input: str,
    options: IpCheckOptions | Mapping[str, Any] | None = None,
) -> IpCheckResult:
    opts = _coerce_ip_check_options(options)
    parsed = parse_ip_address(ip_input)
    if parsed is None:
        return IpCheckResult(allowed=False, rule_id="egress_invalid_ip")

    custom_cidrs = tuple(parse_cidr(c) for c in opts.blocked_cidrs)
    for cidr in custom_cidrs:
        if _ip_matches_cidr_symmetric(parsed, cidr):
            return IpCheckResult(
                allowed=False,
                parsed=parsed,
                category="custom_blocked_cidr",
                rule_id=f"egress_blocked_cidr:{cidr.raw}",
                matched_cidr=cidr.raw,
            )

    if opts.allow_private_networks:
        if parsed.zone_id is not None:
            return IpCheckResult(
                allowed=False,
                parsed=parsed,
                rule_id="egress_ipv6_zone_id_not_allowed",
            )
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

    # Reject IPv6 zone IDs on public literals as well so direct check_ip_address matches URL/DNS flows.
    if parsed.zone_id is not None:
        return IpCheckResult(
            allowed=False,
            parsed=parsed,
            rule_id="egress_ipv6_zone_id_not_allowed",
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


def _match_sensitive_tld(host_lower: str) -> str | None:
    stripped = host_lower.rstrip(".")
    if not stripped:
        return None
    last_dot = stripped.rfind(".")
    tld_label = stripped if last_dot == -1 else stripped[last_dot + 1 :]
    return f".{tld_label}" if tld_label in _SENSITIVE_TLD_LABELS else None


def _format_canonical_cidr(cidr: ParsedCidr) -> str:
    ip_str = (
        _format_ipv4(cidr.network)
        if cidr.version == 4
        else _format_ipv6_canonical(cidr.network)
    )
    return f"{ip_str}/{cidr.prefix_length}"


def _parse_strict_cidr(raw: str) -> ParsedCidr | None:
    if (
        not isinstance(raw, str)
        or not raw
        or _PRINTABLE_ASCII_ONLY_RE.match(raw) is None
        or "[" in raw
        or "]" in raw
    ):
        return None
    if raw.count("/") > 1:
        return None
    if "/" in raw:
        ip_part, prefix_part = raw.split("/", 1)
    else:
        ip_part, prefix_part = raw, None
    parsed_ip = parse_ip_address(ip_part)
    if parsed_ip is None or parsed_ip.zone_id is not None:
        return None
    total_bits = 32 if parsed_ip.version == 4 else 128
    if prefix_part is not None:
        if _STRICT_CIDR_PREFIX_RE.match(prefix_part) is None:
            return None
        prefix_len = int(prefix_part, 10)
        if prefix_len < 0 or prefix_len > total_bits:
            return None
    else:
        prefix_len = total_bits
    all_ones = _IPV4_MAX if parsed_ip.version == 4 else _IPV6_MAX
    host_bits = total_bits - prefix_len
    mask = 0 if prefix_len == 0 else all_ones ^ ((1 << host_bits) - 1)
    network = parsed_ip.value & mask
    canon_ip = (
        _format_ipv4(network)
        if parsed_ip.version == 4
        else _format_ipv6_canonical(network)
    )
    return ParsedCidr(
        raw=f"{canon_ip}/{prefix_len}",
        version=parsed_ip.version,
        prefix_length=prefix_len,
        network=network,
        mask=mask,
    )


def _ip_to_host_cidr(ip: ParsedIpAddress) -> ParsedCidr:
    prefix_len = 32 if ip.version == 4 else 128
    mask = _IPV4_MAX if ip.version == 4 else _IPV6_MAX
    return ParsedCidr(
        raw=f"{ip.canonical}/{prefix_len}",
        version=ip.version,
        prefix_length=prefix_len,
        network=ip.value,
        mask=mask,
    )


def _cidrs_overlap_same_version(a: ParsedCidr, b: ParsedCidr) -> bool:
    if a.version != b.version:
        return False
    common_mask = a.mask if a.prefix_length <= b.prefix_length else b.mask
    return (a.network & common_mask) == (b.network & common_mask)


def _lift_ipv4_cidr_to_mapped_ipv6(v4: ParsedCidr) -> ParsedCidr:
    prefix_len = 96 + v4.prefix_length
    mask = _IPV4_MAPPED_MASK | v4.mask
    network = _IPV4_MAPPED_PREFIX | v4.network
    return ParsedCidr(
        raw=f"{_format_ipv6_canonical(network)}/{prefix_len}",
        version=6,
        prefix_length=prefix_len,
        network=network,
        mask=mask,
    )


def _cidrs_overlap(a: ParsedCidr, b: ParsedCidr) -> bool:
    if a.version == b.version:
        return _cidrs_overlap_same_version(a, b)
    if a.version == 6 and b.version == 4:
        return _cidrs_overlap_same_version(a, _lift_ipv4_cidr_to_mapped_ipv6(b))
    return _cidrs_overlap_same_version(_lift_ipv4_cidr_to_mapped_ipv6(a), b)


def _cidr_contained_in(inner: ParsedCidr, outer: ParsedCidr) -> bool:
    if inner.version != outer.version:
        return False
    if inner.prefix_length < outer.prefix_length:
        return False
    return (inner.network & outer.mask) == outer.network


_IPV4_MAPPED_IPV6_CIDR = ParsedCidr(
    raw="::ffff:0.0.0.0/96",
    version=6,
    prefix_length=96,
    network=_IPV4_MAPPED_PREFIX,
    mask=_IPV4_MAPPED_MASK,
)


def _host_matches_pattern(normalized_host: str, raw_pattern: str) -> bool:
    trimmed = raw_pattern.strip()
    if "/" in trimmed:
        cidr = _parse_strict_cidr(trimmed)
        if cidr is None:
            return False
        host_ip = parse_ip_address(normalized_host)
        if host_ip is None or host_ip.zone_id is not None:
            return False
        return _ip_matches_cidr_symmetric(host_ip, cidr)
    pattern = _normalize_host_pattern(raw_pattern)
    if pattern is None:
        return False
    if pattern.startswith("*."):
        suffix = pattern[1:]  # '.example.com'
        return normalized_host.endswith(suffix) and len(normalized_host) > len(suffix)
    if normalized_host == pattern:
        return True
    host_ip = parse_ip_address(normalized_host)
    pattern_ip = parse_ip_address(pattern)
    if (
        host_ip is not None
        and pattern_ip is not None
        and host_ip.zone_id is None
        and pattern_ip.zone_id is None
    ):
        return (
            host_ip.canonical == pattern_ip.canonical
            or host_ip.mapped_ipv4 == pattern_ip.canonical
            or pattern_ip.mapped_ipv4 == host_ip.canonical
        )
    return False


def _normalize_protocol_set(protocols: Sequence[str] | None) -> set[str]:
    src = protocols if protocols else DEFAULT_ALLOWED_PROTOCOLS
    out: set[str] = set()
    for p in src:
        clean = p.strip().lower()
        if not clean:
            continue
        out.add(clean if clean.endswith(":") else f"{clean}:")
    return out


def _punycode_adapt(delta: int, num_points: int, first_time: bool) -> int:
    d = delta // _PUNY_DAMP if first_time else delta >> 1
    d += d // num_points
    k = 0
    threshold = ((_PUNY_BASE - _PUNY_TMIN) * _PUNY_TMAX) >> 1
    while d > threshold:
        d //= _PUNY_BASE - _PUNY_TMIN
        k += _PUNY_BASE
    return k + ((_PUNY_BASE - _PUNY_TMIN + 1) * d) // (d + _PUNY_SKEW)


def _punycode_digit_to_value(code: int) -> int:
    if 0x61 <= code <= 0x7A:
        return code - 0x61
    if 0x30 <= code <= 0x39:
        return code - 0x30 + 26
    return -1


def _punycode_value_to_digit(digit: int) -> str:
    return chr(0x61 + digit) if digit < 26 else chr(0x30 + (digit - 26))


def _encode_punycode_code_points(code_points: Sequence[int]) -> str | None:
    output: list[str] = [chr(cp) for cp in code_points if cp < 0x80]
    basic_length = len(output)
    handled = basic_length
    if basic_length > 0:
        output.append("-")

    n = _PUNY_INITIAL_N
    delta = 0
    bias = _PUNY_INITIAL_BIAS

    while handled < len(code_points):
        m = min(cp for cp in code_points if cp >= n)
        if m - n > (_PUNY_MAX_INT - delta) // (handled + 1):
            return None
        delta += (m - n) * (handled + 1)
        n = m

        for cp in code_points:
            if cp < n:
                delta += 1
                if delta > _PUNY_MAX_INT:
                    return None
            elif cp == n:
                q = delta
                k = _PUNY_BASE
                while True:
                    t = (
                        _PUNY_TMIN
                        if k <= bias
                        else (_PUNY_TMAX if k >= bias + _PUNY_TMAX else k - bias)
                    )
                    if q < t:
                        break
                    output.append(_punycode_value_to_digit(t + ((q - t) % (_PUNY_BASE - t))))
                    q = (q - t) // (_PUNY_BASE - t)
                    k += _PUNY_BASE
                output.append(_punycode_value_to_digit(q))
                bias = _punycode_adapt(delta, handled + 1, handled == basic_length)
                delta = 0
                handled += 1
        delta += 1
        n += 1

    return "".join(output)


def _decode_punycode_label(encoded: str) -> str | None:
    if not encoded or len(encoded) > 59:
        return None
    output: list[int] = []
    delim = encoded.rfind("-")
    pos = 0
    if delim == 0:
        return None
    if delim > 0:
        for ch in encoded[:delim]:
            cp = ord(ch)
            if cp >= 0x80:
                return None
            output.append(cp)
        pos = delim + 1
        if pos >= len(encoded):
            return None

    n = _PUNY_INITIAL_N
    i = 0
    bias = _PUNY_INITIAL_BIAS
    non_ascii_count = 0

    while pos < len(encoded):
        oldi = i
        w = 1
        k = _PUNY_BASE
        while True:
            if pos >= len(encoded):
                return None
            digit = _punycode_digit_to_value(ord(encoded[pos]))
            pos += 1
            if digit < 0:
                return None
            if digit > (_PUNY_MAX_INT - i) // w:
                return None
            i += digit * w
            t = (
                _PUNY_TMIN
                if k <= bias
                else (_PUNY_TMAX if k >= bias + _PUNY_TMAX else k - bias)
            )
            if digit < t:
                break
            if w > _PUNY_MAX_INT // (_PUNY_BASE - t):
                return None
            w *= _PUNY_BASE - t
            k += _PUNY_BASE

        out_len = len(output) + 1
        bias = _punycode_adapt(i - oldi, out_len, oldi == 0)
        n_delta = i // out_len
        if n_delta > _UNICODE_MAX_CP - n:
            return None
        n += n_delta
        i %= out_len

        if n < 0x80 or (0xD800 <= n <= 0xDFFF) or n > _UNICODE_MAX_CP:
            return None
        output.insert(i, n)
        non_ascii_count += 1
        i += 1
        if len(output) > 63:
            return None

    if non_ascii_count == 0:
        return None

    if _encode_punycode_code_points(output) != encoded:
        return None

    return "".join(chr(cp) for cp in output)


def _decode_percent_runs_strict_utf8(text: str, *, multi_pass: bool = False) -> str | None:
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

    pattern = _MULTI_PERCENT_RUN_RE if multi_pass else _PERCENT_RUN_RE
    decoded = pattern.sub(_repl, text)
    if failed:
        return None
    if multi_pass:
        # On pass >= 2 (after `%25` decoded to literal `%`), decode single ASCII escapes
        # while avoiding false positives on literal `%` + word like `?q=100%25facade`.
        decoded = _ASCII_PERCENT_RE.sub(lambda m: chr(int(m.group(1), 16)), decoded)
    return decoded


def _has_smuggled_or_invalid_percent_encoding(text: str) -> bool:
    if _MALFORMED_PERCENT_RE.search(text) is not None:
        return True
    if _SMUGGLED_CONTROL_PERCENT_RE.search(text) is not None:
        return True
    if "%" not in text:
        return False

    current = text
    for pass_idx in range(5):
        decoded = _decode_percent_runs_strict_utf8(current, multi_pass=pass_idx > 0)
        if decoded is None:
            return True
        if _CONTROL_OR_LINE_BREAK_RE.search(decoded) is not None:
            return True
        if decoded == current:
            break
        current = decoded
    return False


def _validate_url_length(raw_url: str, max_url_length: int | float) -> str | None:
    if (
        isinstance(max_url_length, bool)
        or not isinstance(max_url_length, (int, float))
        or not math.isfinite(max_url_length)
        or max_url_length < 0
    ):
        return "egress_invalid_max_url_length"
    if len(raw_url) > max_url_length:
        return "egress_url_too_long"
    if len(unicodedata.normalize("NFKC", raw_url)) > max_url_length:
        return "egress_url_too_long"
    return None


def _is_valid_dns_hostname(host_lower: str) -> bool:
    if not host_lower or len(host_lower) > 253:
        return False
    if host_lower.startswith(".") or host_lower.endswith(".") or ".." in host_lower:
        return False
    return all(_DNS_LABEL_RE.match(label) is not None for label in host_lower.split("."))


def _validate_punycode_hostname(
    host_lower: str, pol: OutboundUrlPolicy
) -> tuple[OutboundUrlDenyReason, str] | None:
    labels = host_lower.split(".")
    has_punycode = False
    decoded_labels: list[str] = []

    for label in labels:
        if label.startswith("xn--"):
            has_punycode = True
            decoded = _decode_punycode_label(label[4:])
            if decoded is None:
                return ("invalid_host", "egress_invalid_punycode")
            nfkc = unicodedata.normalize("NFKC", decoded)
            nfkd = unicodedata.normalize("NFKD", decoded)
            if (
                _PUNYCODE_DISALLOWED_CHAR_RE.search(decoded) is not None
                or _PUNYCODE_DISALLOWED_CHAR_RE.search(nfkc) is not None
                or _PUNYCODE_DISALLOWED_CHAR_RE.search(nfkd) is not None
                or len(nfkc) > 63
            ):
                return ("invalid_host", "egress_punycode_disallowed_char")
            decoded_labels.append(nfkc.lower())
        else:
            decoded_labels.append(label)

    if not has_punycode:
        return None

    decoded_host = ".".join(decoded_labels)
    as_ip = parse_ip_address(decoded_host)
    if as_ip is not None:
        ip_check = check_ip_address(
            decoded_host,
            IpCheckOptions(
                allow_private_networks=pol.allow_private_networks,
                blocked_cidrs=pol.blocked_cidrs,
            ),
        )
        if not ip_check.allowed:
            return ("ssrf_blocked", ip_check.rule_id or "egress_ssrf_blocked")
        return ("invalid_host", "egress_punycode_ip_literal")

    if _looks_like_malformed_ipv4(decoded_host):
        return ("invalid_host", "egress_punycode_ip_literal")

    if not pol.allow_private_networks:
        blocked_name = _is_default_blocked_hostname(decoded_host)
        if blocked_name is not None:
            return ("ssrf_blocked", f"egress_ssrf_hostname:{blocked_name}")

    if pol.block_sensitive_tlds:
        sensitive_tld = _match_sensitive_tld(decoded_host)
        if sensitive_tld is not None:
            return ("host_blocked", f"egress_sensitive_tld:{sensitive_tld}")

    for pattern in pol.blocked_hosts:
        if _host_matches_pattern(decoded_host, pattern):
            return ("host_blocked", f"egress_host_blocked:{pattern}")

    return None


def _canonicalize_url_rest(rest: str) -> str:
    if rest == "":
        return "/"
    path_end = len(rest)
    for idx, ch in enumerate(rest):
        if ch in "?#":
            path_end = idx
            break
    raw_path = rest[:path_end]
    suffix = rest[path_end:]
    canonical_path = "/" if raw_path == "" else _resolve_relative_path("/", raw_path)
    return f"{canonical_path}{suffix}"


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
    path_part = _canonicalize_url_rest(rest)
    return f"{protocol}//{host_part}{port_part}{path_part}"


def check_outbound_url(
    raw_url: str,
    policy: OutboundUrlPolicyInput = None,
) -> OutboundUrlCheckResult:
    """Evaluate an outbound URL against deny-by-default allowlist, protocol/port, hygiene, and SSRF checks."""
    return _with_url_recovery_hint(_check_outbound_url_core(raw_url, policy))


def _check_outbound_url_core(
    raw_url: str,
    policy: OutboundUrlPolicyInput = None,
) -> OutboundUrlCheckResult:
    pol = _coerce_outbound_url_policy(policy)

    if not isinstance(raw_url, str) or len(raw_url) == 0:
        return OutboundUrlCheckResult(
            allowed=False, reason="invalid_url", rule_id="egress_invalid_url"
        )

    length_err = _validate_url_length(raw_url, pol.max_url_length)
    if length_err is not None:
        return OutboundUrlCheckResult(
            allowed=False, reason="invalid_url", rule_id=length_err
        )

    if _ASCII_WHITESPACE_OR_CONTROL_RE.search(raw_url) or "\\" in raw_url:
        return OutboundUrlCheckResult(
            allowed=False, reason="invalid_url", rule_id="egress_invalid_url"
        )

    if _has_smuggled_or_invalid_percent_encoding(raw_url):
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
            rule_id="egress_protocol_not_allowed",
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

    if rest and not _PRINTABLE_ASCII_ONLY_RE.match(rest):
        return OutboundUrlCheckResult(
            allowed=False,
            reason="invalid_url",
            rule_id="egress_non_ascii_url",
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
            if ip_check.rule_id == "egress_ipv6_zone_id_not_allowed":
                return OutboundUrlCheckResult(
                    allowed=False,
                    reason="invalid_host",
                    rule_id="egress_ipv6_zone_id_not_allowed",
                    protocol=protocol,
                    hostname=ip_check.parsed.canonical,
                )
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
            puny_err = _validate_punycode_hostname(host_lower, pol)
            if puny_err is not None:
                return OutboundUrlCheckResult(
                    allowed=False,
                    reason=puny_err[0],
                    rule_id=puny_err[1],
                    protocol=protocol,
                    hostname=host_lower,
                    port=effective_port,
                )
            normalized_host = host_lower

    if pol.block_sensitive_tlds and not is_ip_literal:
        sensitive_tld = _match_sensitive_tld(normalized_host)
        if sensitive_tld is not None:
            return OutboundUrlCheckResult(
                allowed=False,
                reason="host_blocked",
                rule_id=f"egress_sensitive_tld:{sensitive_tld}",
                protocol=protocol,
                hostname=normalized_host,
                port=effective_port,
                is_ip_literal=is_ip_literal,
            )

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
        validated_ips=(canonical_ip,) if canonical_ip is not None else None,
    )


def _validate_cname_chain(
    cname_chain: Sequence[str],
    pol: OutboundUrlPolicy,
    url_res: OutboundUrlCheckResult,
) -> OutboundUrlCheckResult | None:
    if isinstance(cname_chain, (str, bytes, bytearray)):
        return OutboundUrlCheckResult(
            allowed=False,
            reason="invalid_host",
            rule_id="egress_invalid_cname_chain",
            protocol=url_res.protocol,
            hostname=url_res.hostname,
            port=url_res.port,
        )

    for raw_target in cname_chain:
        if (
            not isinstance(raw_target, str)
            or not raw_target
            or not _PRINTABLE_ASCII_ONLY_RE.match(raw_target)
        ):
            return OutboundUrlCheckResult(
                allowed=False,
                reason="invalid_host",
                rule_id="egress_invalid_cname",
                protocol=url_res.protocol,
                hostname=url_res.hostname,
                port=url_res.port,
            )

        lower = raw_target.lower()
        clean = lower[:-1] if lower.endswith(".") and not lower.endswith("..") else lower
        if not clean:
            return OutboundUrlCheckResult(
                allowed=False,
                reason="invalid_host",
                rule_id="egress_invalid_cname",
                protocol=url_res.protocol,
                hostname=url_res.hostname,
                port=url_res.port,
            )

        parsed_ip = parse_ip_address(clean)
        if parsed_ip is not None:
            ip_check = check_ip_address(
                clean,
                IpCheckOptions(
                    allow_private_networks=pol.allow_private_networks,
                    blocked_cidrs=pol.blocked_cidrs,
                ),
            )
            if not ip_check.allowed:
                return OutboundUrlCheckResult(
                    allowed=False,
                    reason="ssrf_blocked",
                    rule_id=f"egress_cname_{ip_check.rule_id or 'ssrf_blocked'}",
                    protocol=url_res.protocol,
                    hostname=url_res.hostname,
                    port=url_res.port,
                    blocked_ip=parsed_ip.canonical,
                    ssrf_category=ip_check.category,
                )
            return OutboundUrlCheckResult(
                allowed=False,
                reason="invalid_host",
                rule_id="egress_cname_ip_literal",
                protocol=url_res.protocol,
                hostname=url_res.hostname,
                port=url_res.port,
            )

        if not pol.allow_private_networks:
            blocked_name = _is_default_blocked_hostname(clean)
            if blocked_name is not None:
                return OutboundUrlCheckResult(
                    allowed=False,
                    reason="ssrf_blocked",
                    rule_id=f"egress_cname_ssrf_hostname:{blocked_name}",
                    protocol=url_res.protocol,
                    hostname=url_res.hostname,
                    port=url_res.port,
                )

        if _looks_like_malformed_ipv4(clean) or not _is_valid_dns_hostname(clean):
            return OutboundUrlCheckResult(
                allowed=False,
                reason="invalid_host",
                rule_id="egress_invalid_cname",
                protocol=url_res.protocol,
                hostname=url_res.hostname,
                port=url_res.port,
            )

        puny_err = _validate_punycode_hostname(clean, pol)
        if puny_err is not None:
            puny_suffix = (
                puny_err[1][len("egress_") :]
                if puny_err[1].startswith("egress_")
                else puny_err[1]
            )
            return OutboundUrlCheckResult(
                allowed=False,
                reason=puny_err[0],
                rule_id=f"egress_cname_{puny_suffix}",
                protocol=url_res.protocol,
                hostname=url_res.hostname,
                port=url_res.port,
            )

        if pol.block_sensitive_tlds:
            sensitive_tld = _match_sensitive_tld(clean)
            if sensitive_tld is not None:
                return OutboundUrlCheckResult(
                    allowed=False,
                    reason="host_blocked",
                    rule_id=f"egress_cname_sensitive_tld:{sensitive_tld}",
                    protocol=url_res.protocol,
                    hostname=url_res.hostname,
                    port=url_res.port,
                )

        for pattern in pol.blocked_hosts:
            if _host_matches_pattern(clean, pattern):
                return OutboundUrlCheckResult(
                    allowed=False,
                    reason="host_blocked",
                    rule_id=f"egress_cname_host_blocked:{pattern}",
                    protocol=url_res.protocol,
                    hostname=url_res.hostname,
                    port=url_res.port,
                )

    return None


def validate_resolved_addresses(
    raw_url: str,
    resolved_ips: Sequence[str],
    policy: OutboundUrlPolicyInput = None,
    *,
    cname_chain: Sequence[str] | None = None,
) -> OutboundUrlCheckResult:
    """Validate an outbound URL together with DNS-resolved IPs and optional CNAME targets."""
    return _with_url_recovery_hint(
        _validate_resolved_addresses_core(
            raw_url, resolved_ips, policy, cname_chain=cname_chain
        )
    )


def _validate_resolved_addresses_core(
    raw_url: str,
    resolved_ips: Sequence[str],
    policy: OutboundUrlPolicyInput = None,
    *,
    cname_chain: Sequence[str] | None = None,
) -> OutboundUrlCheckResult:
    pol = _coerce_outbound_url_policy(policy)
    url_res = check_outbound_url(raw_url, pol)
    if not url_res.allowed:
        return url_res

    if cname_chain is not None:
        cname_fail = _validate_cname_chain(cname_chain, pol, url_res)
        if cname_fail is not None:
            return cname_fail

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
    validated_ips: list[str] = []
    seen_ips: set[str] = set()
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
            if ip_check.rule_id == "egress_ipv6_zone_id_not_allowed":
                return OutboundUrlCheckResult(
                    allowed=False,
                    reason="invalid_ip",
                    rule_id="egress_resolved_ip_zone_id_not_allowed",
                    protocol=url_res.protocol,
                    hostname=url_res.hostname,
                    port=url_res.port,
                )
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
        if ip_check.parsed.canonical not in seen_ips:
            seen_ips.add(ip_check.parsed.canonical)
            validated_ips.append(ip_check.parsed.canonical)

    return replace(url_res, validated_ips=tuple(validated_ips))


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
        or not _PRINTABLE_ASCII_ONLY_RE.match(location)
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


_ABSOLUTE_URL_SCHEME_RE = re.compile(r"\A[a-zA-Z][a-zA-Z0-9+.-]*://")


def validate_redirect_hop(
    current_url: str,
    location_header: Any,
    policy: OutboundUrlPolicyInput = None,
    *,
    hop_index: int = 0,
    resolved_ips: Sequence[str] | None = None,
    cname_chain: Sequence[str] | None = None,
    visited_urls: AbstractSet[str] | None = None,
) -> OutboundUrlCheckResult:
    """Validate a single HTTP redirect hop resolved against current_url."""
    return _with_url_recovery_hint(
        _validate_redirect_hop_core(
            current_url,
            location_header,
            policy,
            hop_index=hop_index,
            resolved_ips=resolved_ips,
            cname_chain=cname_chain,
            visited_urls=visited_urls,
        )
    )


def _validate_redirect_hop_core(
    current_url: str,
    location_header: Any,
    policy: OutboundUrlPolicyInput = None,
    *,
    hop_index: int = 0,
    resolved_ips: Sequence[str] | None = None,
    cname_chain: Sequence[str] | None = None,
    visited_urls: AbstractSet[str] | None = None,
) -> OutboundUrlCheckResult:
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

    if (
        not pol.allow_relative_redirects
        and isinstance(location_header, str)
        and len(location_header) > 0
        and not _ASCII_WHITESPACE_OR_CONTROL_RE.search(location_header)
        and _PRINTABLE_ASCII_ONLY_RE.match(location_header) is not None
        and "\\" not in location_header
        and _ABSOLUTE_URL_SCHEME_RE.match(location_header) is None
    ):
        return OutboundUrlCheckResult(
            allowed=False,
            reason="invalid_url",
            rule_id="egress_relative_redirect_not_allowed",
        )

    target_url = _resolve_location_header(current_check.normalized_url, location_header)
    if target_url is None:
        return OutboundUrlCheckResult(
            allowed=False,
            reason="invalid_url",
            rule_id="egress_invalid_redirect_location",
        )

    target_check = (
        validate_resolved_addresses(
            target_url, resolved_ips, pol, cname_chain=cname_chain
        )
        if resolved_ips is not None
        else check_outbound_url(target_url, pol)
    )
    if not target_check.allowed:
        return target_check

    if resolved_ips is None and cname_chain is not None:
        cname_fail = _validate_cname_chain(cname_chain, pol, target_check)
        if cname_fail is not None:
            return cname_fail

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
    policy: OutboundUrlPolicyInput = None,
    *,
    initial_resolved_ips: Sequence[str] | None = None,
    initial_cname_chain: Sequence[str] | None = None,
) -> RedirectChainCheckResult:
    """Validate an initial URL and a sequence of redirect hops end-to-end."""
    pol = _coerce_outbound_url_policy(policy)
    if initial_resolved_ips is not None:
        initial_check = validate_resolved_addresses(
            initial_url,
            initial_resolved_ips,
            pol,
            cname_chain=initial_cname_chain,
        )
    else:
        initial_check = check_outbound_url(initial_url, pol)
        if initial_check.allowed and initial_cname_chain is not None:
            cname_fail = _validate_cname_chain(initial_cname_chain, pol, initial_check)
            if cname_fail is not None:
                initial_check = cname_fail

    if not initial_check.allowed or initial_check.normalized_url is None:
        return RedirectChainCheckResult(
            allowed=False,
            hops=(),
            reason=initial_check.reason,
            rule_id=initial_check.rule_id,
            recovery_hint=initial_check.recovery_hint
            or resolve_recovery_hint(
                category="egress",
                reason=initial_check.reason,
                rule_id=initial_check.rule_id,
            ),
        )

    visited: set[str] = {initial_check.normalized_url}
    hops: list[OutboundUrlCheckResult] = []
    current_url = initial_check.normalized_url

    for idx, raw_hop in enumerate(redirect_hops):
        if isinstance(raw_hop, str):
            loc: Any = raw_hop
            hop_ips: Any = None
            hop_cnames: Any = None
        elif isinstance(raw_hop, RedirectHopInput):
            loc = raw_hop.location
            hop_ips = raw_hop.resolved_ips
            hop_cnames = raw_hop.cname_chain
        elif isinstance(raw_hop, Mapping):
            loc = raw_hop.get("location")
            raw_ips = raw_hop.get("resolved_ips", raw_hop.get("resolvedIps"))
            if raw_ips is None:
                hop_ips = None
            elif isinstance(raw_ips, (str, bytes, bytearray)):
                hop_ips = raw_ips
            else:
                hop_ips = tuple(str(x) for x in raw_ips)
            raw_cnames = raw_hop.get("cname_chain", raw_hop.get("cnameChain"))
            if raw_cnames is None:
                hop_cnames = None
            elif isinstance(raw_cnames, (str, bytes, bytearray)):
                hop_cnames = raw_cnames
            else:
                hop_cnames = tuple(str(x) for x in raw_cnames)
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
            cname_chain=hop_cnames,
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
                recovery_hint=hop_res.recovery_hint
                or resolve_recovery_hint(
                    category="egress",
                    reason=hop_res.reason,
                    rule_id=hop_res.rule_id,
                ),
            )

        visited.add(hop_res.normalized_url)
        current_url = hop_res.normalized_url

    return RedirectChainCheckResult(
        allowed=True,
        final_url=current_url,
        hops=tuple(hops),
        initial_validated_ips=initial_check.validated_ips,
    )


def _parse_url_origin(raw_url: str) -> tuple[str, str, int] | None:
    if (
        not isinstance(raw_url, str)
        or not raw_url
        or _ASCII_WHITESPACE_OR_CONTROL_RE.search(raw_url)
        or not _PRINTABLE_ASCII_ONLY_RE.match(raw_url)
        or "\\" in raw_url
    ):
        return None
    scheme_match = _URL_SCHEME_RE.match(raw_url)
    if not scheme_match:
        return None
    protocol = f"{scheme_match.group(1).lower()}:"
    after_scheme = scheme_match.group(2)
    if not after_scheme.startswith("//"):
        return None

    after_slashes = after_scheme[2:]
    authority_end = len(after_slashes)
    for idx, ch in enumerate(after_slashes):
        if ch in "/?#":
            authority_end = idx
            break
    raw_authority = after_slashes[:authority_end]
    if not raw_authority or "@" in raw_authority or _ENCODED_AT_RE.search(raw_authority):
        return None

    raw_host: str
    raw_port: str | None = None
    is_bracketed_ipv6 = False

    if raw_authority.startswith("["):
        close_idx = raw_authority.find("]")
        if close_idx == -1:
            return None
        raw_host = raw_authority[: close_idx + 1]
        is_bracketed_ipv6 = True
        remainder = raw_authority[close_idx + 1 :]
        if remainder:
            if not remainder.startswith(":"):
                return None
            raw_port = remainder[1:]
    else:
        if "[" in raw_authority or "]" in raw_authority:
            return None
        colon_count = raw_authority.count(":")
        if colon_count > 1:
            return None
        if colon_count == 1:
            raw_host, raw_port = raw_authority.split(":", 1)
        else:
            raw_host = raw_authority
        if "%" in raw_host or (raw_port is not None and "%" in raw_port):
            return None

    if not raw_host:
        return None

    if raw_port is not None:
        if not _PORT_DIGITS_RE.match(raw_port):
            return None
        port = int(raw_port, 10)
        if port < 1 or port > 65535:
            return None
    else:
        default_port = _PROTOCOL_DEFAULT_PORTS.get(protocol)
        if default_port is None:
            return None
        port = default_port

    if is_bracketed_ipv6:
        parsed = parse_ip_address(raw_host)
        if parsed is None or parsed.zone_id is not None:
            return None
        normalized_host = parsed.canonical
    else:
        host_lower = raw_host.lower()
        parsed = parse_ip_address(host_lower)
        if parsed is not None and parsed.version == 4:
            normalized_host = parsed.canonical
        else:
            if not _is_valid_dns_hostname(host_lower):
                return None
            normalized_host = host_lower

    return (protocol, normalized_host, port)


def sanitize_redirect_headers(
    from_url: str,
    to_url: str,
    headers: Mapping[str, Any],
) -> dict[str, Any]:
    """Strip Authorization, Proxy-Authorization, Cookie, and Host on any cross-origin redirect.

    Preserves headers on same-origin redirects and fails closed (strips) on invalid URLs.
    """
    from_origin = _parse_url_origin(from_url)
    to_origin = _parse_url_origin(to_url)
    same_origin = (
        from_origin is not None and to_origin is not None and from_origin == to_origin
    )
    out: dict[str, Any] = {}
    for key, value in headers.items():
        if not same_origin and str(key).lower() in _SENSITIVE_REDIRECT_HEADERS:
            continue
        out[key] = list(value) if isinstance(value, list) else value
    return out


def validate_http_headers(headers: Mapping[str, Any]) -> HttpHeaderValidationResult:
    """Strictly validate HTTP header names and values against CRLF, control chars, and non-ASCII."""
    if not isinstance(headers, Mapping):
        return HttpHeaderValidationResult(
            valid=False,
            reason="invalid_header_name",
            rule_id="egress_invalid_headers_object",
            recovery_hint=resolve_recovery_hint(
                category="egress",
                reason="invalid_header_name",
                rule_id="egress_invalid_headers_object",
            ),
        )

    for name, raw_val in headers.items():
        if not isinstance(name, str) or not _HTTP_HEADER_NAME_RE.match(name):
            return HttpHeaderValidationResult(
                valid=False,
                reason="invalid_header_name",
                rule_id="egress_invalid_header_name",
                header_name=str(name) if name is not None else None,
                recovery_hint=resolve_recovery_hint(
                    category="egress",
                    reason="invalid_header_name",
                    rule_id="egress_invalid_header_name",
                ),
            )

        values: Sequence[Any]
        if isinstance(raw_val, (list, tuple)):
            values = raw_val
        else:
            values = (raw_val,)

        for val in values:
            if not isinstance(val, str) or not _HTTP_HEADER_VALUE_RE.match(val):
                return HttpHeaderValidationResult(
                    valid=False,
                    reason="invalid_header_value",
                    rule_id="egress_invalid_header_value",
                    header_name=name,
                    recovery_hint=resolve_recovery_hint(
                        category="egress",
                        reason="invalid_header_value",
                        rule_id="egress_invalid_header_value",
                    ),
                )

    return HttpHeaderValidationResult(valid=True)


def coerce_outbound_url_policy(
    policy: OutboundUrlPolicyInput,
) -> OutboundUrlPolicy:
    """Normalize an OutboundUrlPolicy from a dataclass, normalized policy, mapping (snake/camelCase), or None."""
    return _coerce_outbound_url_policy(policy)


_URL_LIKE_KEYS: frozenset[str] = frozenset(
    {
        "url",
        "urls",
        "uri",
        "uris",
        "endpoint",
        "endpoints",
        "webhook",
        "webhooks",
        "callback",
        "callbacks",
        "targeturl",
        "target_url",
        "targeturi",
        "target_uri",
    }
)

_URL_KEY_SEP_SUFFIX_RE = re.compile(
    r"(?:^|[_-])(?:url|urls|uri|uris|endpoint|endpoints|webhook|webhooks|callback|callbacks)$",
    re.IGNORECASE,
)

_URL_KEY_CAMEL_SUFFIX_RE = re.compile(
    r"(?:[a-zA-Z0-9](?:Url|Urls|Uri|Uris|Endpoint|Endpoints|Webhook|Webhooks|Callback|Callbacks)|[a-z0-9](?:URL|URLs|URI|URIs))$"
)

_NETWORK_URL_CONTROL_STRIP_RE = re.compile(r"[\x00-\x1f\x7f\ufeff]+")
_NETWORK_URL_SCHEME_RE = re.compile(
    r"\A(?:https?:[/\\]+|https?:[^\s/\\]\S*\Z|(?:ftp|ftps|gopher|dict|ldap|ldaps|ws|wss|telnet|ssh)://)",
    re.IGNORECASE,
)

_SKIP_URL_OBJECT_TYPES = (
    type,
    types.ModuleType,
    types.FunctionType,
    types.MethodType,
    types.BuiltinFunctionType,
    types.BuiltinMethodType,
)


def _get_url_instance_dict(node: Any) -> dict[str, Any] | None:
    try:
        d = object.__getattribute__(node, "__dict__")
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def _safe_get_url_model_dump(node: Any) -> Any:
    if callable(getattr(type(node), "model_dump", None)):
        try:
            return getattr(node, "model_dump")
        except Exception:
            return None
    d = _get_url_instance_dict(node)
    if d is not None:
        fn = d.get("model_dump")
        if callable(fn):
            return fn
    return None


def _iter_url_object_attributes(node: Any) -> list[tuple[str, Any]]:
    """Collect inspectable attributes from dataclasses, __slots__ (incl. mangled), @property, and Pydantic models."""
    attrs: list[tuple[str, Any]] = []
    seen_names: set[str] = set()

    if dataclasses.is_dataclass(node) and not isinstance(node, type):
        for f in dataclasses.fields(node):
            seen_names.add(f.name)
            try:
                attrs.append((f.name, getattr(node, f.name)))
            except Exception:
                continue

    node_dict = _get_url_instance_dict(node)
    if node_dict is not None:
        for k, v in node_dict.items():
            if not isinstance(k, str):
                continue
            if k.startswith("__") and k.endswith("__"):
                continue
            if k in seen_names:
                continue
            seen_names.add(k)
            attrs.append((k, v))

    for cls in type(node).__mro__:
        raw_slots = cls.__dict__.get("__slots__", ())
        slot_names: Sequence[str] = (
            (raw_slots,) if isinstance(raw_slots, str) else raw_slots
        )
        for slot in slot_names:
            if not isinstance(slot, str) or slot in (
                "__dict__",
                "__weakref__",
                "__pydantic_fields_set__",
            ):
                continue
            if slot.startswith("__") and not slot.endswith("__"):
                cls_name = cls.__name__.lstrip("_")
                slot = f"_{cls_name}{slot}" if cls_name else slot
            if slot in seen_names:
                continue
            seen_names.add(slot)
            try:
                attrs.append((slot, getattr(node, slot)))
            except Exception:
                continue

        for name, desc in cls.__dict__.items():
            if name.startswith("_") or name in seen_names:
                continue
            if isinstance(desc, property):
                seen_names.add(name)
                try:
                    attrs.append((name, getattr(node, name)))
                except Exception:
                    continue

    model_fields = getattr(type(node), "model_fields", None)
    if isinstance(model_fields, Mapping):
        for name in model_fields:
            if not isinstance(name, str) or name in seen_names:
                continue
            seen_names.add(name)
            try:
                attrs.append((name, getattr(node, name)))
            except Exception:
                continue

    model_dump_fn = _safe_get_url_model_dump(node)
    if callable(model_dump_fn):
        try:
            dumped = model_dump_fn()
        except Exception:
            dumped = None
        if isinstance(dumped, Mapping):
            for k, v in dumped.items():
                k_str = str(k)
                if k_str in seen_names:
                    continue
                seen_names.add(k_str)
                attrs.append((k_str, v))

    return attrs


def is_url_like_key(key: str) -> bool:
    """Return True when an argument key denotes a URL/URI/endpoint/webhook/callback field.

    Requires an exact match, a `_`/`-` separator boundary, or a camelCase boundary to avoid
    false positives on ordinary words like `curl`, `tauri`, or `missouri`.
    """
    return (
        key.lower() in _URL_LIKE_KEYS
        or _URL_KEY_SEP_SUFFIX_RE.search(key) is not None
        or _URL_KEY_CAMEL_SUFFIX_RE.search(key) is not None
    )


def is_http_url_string(value: str) -> bool:
    """Return True when a string value is an HTTP(S) URL (including WHATWG slash/backslash/
    schemeless-slash smuggling and obfuscated control/whitespace prefixes) or a dangerous
    non-file hierarchical network scheme (`ftp://`, `gopher://`, `dict://`, `ldap://`,
    `ws://`, `wss://`, `telnet://`, `ssh://`, etc.), while preserving internal ASCII spaces
    so benign prose like `"HTTP: 200 OK"` does not false-positive.
    """
    normalized = _NETWORK_URL_CONTROL_STRIP_RE.sub("", value).strip()
    return _NETWORK_URL_SCHEME_RE.match(normalized) is not None


def inspect_value_urls(
    value: Any,
    policy: OutboundUrlPolicyInput,
    max_depth: int = DEFAULT_MAX_URL_INSPECT_DEPTH,
) -> list[UrlViolationFinding]:
    """Recursively inspect a value for outbound URL policy violations.

    Validates strings under URL-like keys (`url`, `urls`, `uri`, `uris`, `endpoint`,
    `webhook`, `callback`, `targetUrl`, `*Url`, `*Uri`) as well as any `http(s)://` /
    network-scheme string value under any key. Supports mappings, sequences, NamedTuples,
    dataclasses, `__slots__` (incl. mangled slots), `@property`, and Pydantic v2 models.
    Maintains separate visited sets for plain vs URL-key contexts to prevent container-aliasing
    bypasses. Fails closed if recursion depth exceeds `max_depth`.
    """
    eff_policy = _coerce_outbound_url_policy(policy)
    findings: list[UrlViolationFinding] = []
    seen_plain: set[int] = set()
    seen_under_url_key: set[int] = set()
    keepalive: list[Any] = []

    def _inspect_str(text: str, field_path: str) -> None:
        res = check_outbound_url(text, eff_policy)
        if not res.allowed:
            findings.append(
                UrlViolationFinding(
                    field_path=field_path,
                    reason=res.reason or "invalid_url",
                    rule_id=res.rule_id or "egress_denied",
                    recovery_hint=res.recovery_hint
                    or resolve_recovery_hint(
                        category="egress",
                        reason=res.reason,
                        rule_id=res.rule_id,
                    ),
                )
            )

    def _walk(node: Any, field_path: str, under_url_key: bool, depth: int) -> None:
        if isinstance(node, str):
            if under_url_key or is_http_url_string(node):
                _inspect_str(node, field_path)
            return

        if node is None or isinstance(
            node, (bool, int, float, complex, bytes, bytearray, memoryview)
        ):
            return

        if isinstance(node, _SKIP_URL_OBJECT_TYPES):
            return

        is_mapping = isinstance(node, collections.abc.Mapping)
        is_seq = isinstance(
            node, (list, tuple, set, frozenset, collections.abc.Sequence)
        )
        is_custom_obj = (
            not is_mapping
            and not is_seq
            and (
                (dataclasses.is_dataclass(node) and not isinstance(node, type))
                or _get_url_instance_dict(node) is not None
                or _safe_get_url_model_dump(node) is not None
                or any(
                    "__slots__" in cls.__dict__
                    or any(
                        isinstance(v, property) and not k.startswith("_")
                        for k, v in cls.__dict__.items()
                    )
                    for cls in type(node).__mro__
                )
            )
        )
        if not (is_mapping or is_seq or is_custom_obj):
            return

        if depth > max_depth:
            findings.append(
                UrlViolationFinding(
                    field_path=field_path,
                    reason="max_depth_exceeded",
                    rule_id="egress_max_depth_exceeded",
                    recovery_hint=resolve_recovery_hint(
                        category="egress",
                        reason="max_depth_exceeded",
                        rule_id="egress_max_depth_exceeded",
                    ),
                )
            )
            return

        obj_id = id(node)
        active_seen = seen_under_url_key if under_url_key else seen_plain
        if obj_id in active_seen:
            return
        active_seen.add(obj_id)
        keepalive.append(node)

        if is_seq:
            nt_fields = (
                getattr(type(node), "_fields", None)
                if isinstance(node, tuple)
                else None
            )
            if (
                isinstance(nt_fields, tuple)
                and len(nt_fields) == len(node)
                and all(isinstance(f, str) for f in nt_fields)
            ):
                for fname, item in zip(nt_fields, node):
                    child_path = f"{field_path}.{fname}" if field_path else fname
                    key_is_url = under_url_key or is_url_like_key(fname)
                    _walk(item, child_path, key_is_url, depth + 1)
                return
            for idx, item in enumerate(node):
                child_path = f"{field_path}[{idx}]" if field_path else f"[{idx}]"
                _walk(item, child_path, under_url_key, depth + 1)
            return

        if is_mapping:
            for raw_k, val in node.items():
                key = str(raw_k)
                child_path = f"{field_path}.{key}" if field_path else key
                key_is_url = under_url_key or is_url_like_key(key)
                _walk(val, child_path, key_is_url, depth + 1)
            return

        for attr_name, attr_val in _iter_url_object_attributes(node):
            child_path = f"{field_path}.{attr_name}" if field_path else attr_name
            key_is_url = under_url_key or is_url_like_key(attr_name)
            _walk(attr_val, child_path, key_is_url, depth + 1)

    _walk(value, "", False, 0)
    return findings


@dataclass(frozen=True)
class _CompiledHostPattern:
    kind: Literal["exact_host", "wildcard", "ip", "cidr"]
    raw: str
    canonical: str
    host: str | None = None
    decoded_host: str | None = None
    ip: ParsedIpAddress | None = None
    cidr: ParsedCidr | None = None


def _decode_and_validate_punycode_for_pattern(host_lower: str) -> str | None:
    labels = host_lower.split(".")
    has_punycode = False
    decoded_labels: list[str] = []

    for label in labels:
        if label.startswith("xn--"):
            has_punycode = True
            decoded = _decode_punycode_label(label[4:])
            if decoded is None:
                return None
            nfkc = unicodedata.normalize("NFKC", decoded)
            nfkd = unicodedata.normalize("NFKD", decoded)
            if (
                _PUNYCODE_DISALLOWED_CHAR_RE.search(decoded) is not None
                or _PUNYCODE_DISALLOWED_CHAR_RE.search(nfkc) is not None
                or _PUNYCODE_DISALLOWED_CHAR_RE.search(nfkd) is not None
                or len(nfkc) > 63
            ):
                return None
            decoded_labels.append(nfkc.lower())
        else:
            decoded_labels.append(label)

    if not has_punycode:
        return host_lower

    decoded_host = ".".join(decoded_labels)
    if parse_ip_address(decoded_host) is not None or _looks_like_malformed_ipv4(
        decoded_host
    ):
        return None
    return decoded_host


def _parse_strict_host_pattern(raw: Any) -> _CompiledHostPattern | None:
    if not isinstance(raw, str) or not raw:
        return None
    if _PRINTABLE_ASCII_ONLY_RE.match(raw) is None:
        return None
    if (
        "@" in raw
        or "\\" in raw
        or "?" in raw
        or "#" in raw
        or "%" in raw
        or "://" in raw
    ):
        return None

    if "/" in raw:
        if "*" in raw or "[" in raw or "]" in raw:
            return None
        cidr = _parse_strict_cidr(raw)
        if cidr is None:
            return None
        return _CompiledHostPattern(
            kind="cidr",
            raw=raw,
            canonical=_format_canonical_cidr(cidr),
            cidr=cidr,
        )

    if raw.startswith("[") or raw.endswith("]"):
        if not (raw.startswith("[") and raw.endswith("]")):
            return None
        inner = raw[1:-1]
        if not inner or "[" in inner or "]" in inner or ":" not in inner:
            return None
        parsed = parse_ip_address(raw)
        if parsed is None or parsed.version != 6 or parsed.zone_id is not None:
            return None
        return _CompiledHostPattern(
            kind="ip",
            raw=raw,
            canonical=parsed.canonical,
            ip=parsed,
            cidr=_ip_to_host_cidr(parsed),
        )

    if ":" in raw:
        parsed = parse_ip_address(raw)
        if parsed is None or parsed.version != 6 or parsed.zone_id is not None:
            return None
        return _CompiledHostPattern(
            kind="ip",
            raw=raw,
            canonical=parsed.canonical,
            ip=parsed,
            cidr=_ip_to_host_cidr(parsed),
        )

    lower = raw.lower()

    if "*" in lower:
        if not lower.startswith("*.") or len(lower) <= 2:
            return None
        base = lower[2:]
        if (
            "*" in base
            or parse_ip_address(base) is not None
            or _looks_like_malformed_ipv4(base)
            or not _is_valid_dns_hostname(base)
        ):
            return None
        decoded_base = _decode_and_validate_punycode_for_pattern(base)
        if decoded_base is None:
            return None
        return _CompiledHostPattern(
            kind="wildcard",
            raw=raw,
            canonical=f"*.{base}",
            host=base,
            decoded_host=decoded_base,
        )

    as_ip = parse_ip_address(lower)
    if as_ip is not None and as_ip.version == 4:
        return _CompiledHostPattern(
            kind="ip",
            raw=raw,
            canonical=as_ip.canonical,
            ip=as_ip,
            cidr=_ip_to_host_cidr(as_ip),
        )

    if _looks_like_malformed_ipv4(lower) or not _is_valid_dns_hostname(lower):
        return None

    decoded_host = _decode_and_validate_punycode_for_pattern(lower)
    if decoded_host is None:
        return None

    return _CompiledHostPattern(
        kind="exact_host",
        raw=raw,
        canonical=lower,
        host=lower,
        decoded_host=decoded_host,
    )


def _dns_sets_overlap(
    a_kind: Literal["exact_host", "wildcard"],
    a_value: str,
    b_kind: Literal["exact_host", "wildcard"],
    b_value: str,
) -> bool:
    if a_kind == "exact_host" and b_kind == "exact_host":
        return a_value == b_value
    if a_kind == "exact_host" and b_kind == "wildcard":
        return a_value.endswith(f".{b_value}")
    if a_kind == "wildcard" and b_kind == "exact_host":
        return b_value.endswith(f".{a_value}")
    return (
        a_value == b_value
        or a_value.endswith(f".{b_value}")
        or b_value.endswith(f".{a_value}")
    )


def _compiled_dns_patterns_overlap(
    a: _CompiledHostPattern, b: _CompiledHostPattern
) -> bool:
    assert a.kind in ("exact_host", "wildcard") and b.kind in ("exact_host", "wildcard")
    assert a.host is not None and a.decoded_host is not None
    assert b.host is not None and b.decoded_host is not None

    a_forms = (a.host,) if a.decoded_host == a.host else (a.host, a.decoded_host)
    b_forms = (b.host,) if b.decoded_host == b.host else (b.host, b.decoded_host)
    for af in a_forms:
        for bf in b_forms:
            if _dns_sets_overlap(a.kind, af, b.kind, bf):
                return True
    return False


def _match_default_blocked_overlap(entry: _CompiledHostPattern) -> str | None:
    assert entry.kind in ("exact_host", "wildcard")
    assert entry.host is not None and entry.decoded_host is not None
    forms = (
        (entry.host,)
        if entry.decoded_host == entry.host
        else (entry.host, entry.decoded_host)
    )
    for form in forms:
        for exact in sorted(_DEFAULT_BLOCKED_EXACT_HOSTS):
            if _dns_sets_overlap(entry.kind, form, "exact_host", exact):
                return exact
        for suffix in _DEFAULT_BLOCKED_HOST_SUFFIXES:
            base = suffix[1:]
            if _dns_sets_overlap(entry.kind, form, "wildcard", base):
                return f"*{suffix}"
    return None


def _match_private_cidr_overlap(cidr: ParsedCidr) -> str | None:
    if cidr.version == 4:
        for rule_cidr, _category in _DEFAULT_BLOCKED_IPV4_CIDRS:
            if _cidrs_overlap_same_version(cidr, rule_cidr):
                return _format_canonical_cidr(rule_cidr)
        return None

    if _cidr_contained_in(cidr, _IPV4_MAPPED_IPV6_CIDR):
        for rule_cidr, _category in _DEFAULT_BLOCKED_IPV4_CIDRS:
            if _cidrs_overlap_same_version(
                cidr, _lift_ipv4_cidr_to_mapped_ipv6(rule_cidr)
            ):
                return _format_canonical_cidr(rule_cidr)
        return None

    for rule_cidr, _category in _DEFAULT_BLOCKED_IPV6_CIDRS:
        if _cidrs_overlap_same_version(cidr, rule_cidr):
            return _format_canonical_cidr(rule_cidr)

    if not _cidr_contained_in(cidr, _IPV6_GLOBAL_UNICAST_CIDR):
        return "non_global_ipv6"

    return None


def _sort_ascii(values: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted(set(values)))


def _compute_canonical_policy_hash(normalized: NormalizedOutboundUrlPolicy) -> str:
    canonical_payload: dict[str, Any] = {
        "allowHttpsDowngrade": normalized.allow_https_downgrade,
        "allowPrivateNetworks": normalized.allow_private_networks,
        "allowedDomains": list(normalized.allowed_domains),
        "allowedPorts": (
            list(normalized.allowed_ports)
            if normalized.allowed_ports is not None
            else None
        ),
        "allowedProtocols": list(normalized.allowed_protocols),
        "blockSensitiveTlds": normalized.block_sensitive_tlds,
        "blockedCidrs": list(normalized.blocked_cidrs),
        "blockedHosts": list(normalized.blocked_hosts),
        "maxRedirects": normalized.max_redirects,
        "maxUrlLength": normalized.max_url_length,
    }
    if not normalized.allow_relative_redirects:
        canonical_payload["allowRelativeRedirects"] = False
    canonical_json = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def _is_sequence_not_str(val: Any) -> bool:
    return isinstance(val, (list, tuple))


def _extract_raw_policy_fields(
    policy: OutboundUrlPolicyInput,
    errors: list[PolicyCompileError],
) -> dict[str, Any] | None:
    if policy is None:
        return {}
    if isinstance(policy, (OutboundUrlPolicy, NormalizedOutboundUrlPolicy)):
        return {
            "allowedDomains": policy.allowed_domains,
            "allowedProtocols": policy.allowed_protocols,
            "allowedPorts": policy.allowed_ports,
            "blockedHosts": policy.blocked_hosts,
            "blockedCidrs": policy.blocked_cidrs,
            "allowPrivateNetworks": policy.allow_private_networks,
            "blockSensitiveTlds": policy.block_sensitive_tlds,
            "maxRedirects": policy.max_redirects,
            "allowHttpsDowngrade": policy.allow_https_downgrade,
            "allowRelativeRedirects": policy.allow_relative_redirects,
            "maxUrlLength": policy.max_url_length,
        }
    if not isinstance(policy, Mapping):
        return None

    field_aliases = (
        ("allowed_domains", "allowedDomains"),
        ("allowed_protocols", "allowedProtocols"),
        ("allowed_ports", "allowedPorts"),
        ("blocked_hosts", "blockedHosts"),
        ("blocked_cidrs", "blockedCidrs"),
        ("allow_private_networks", "allowPrivateNetworks"),
        ("block_sensitive_tlds", "blockSensitiveTlds"),
        ("max_redirects", "maxRedirects"),
        ("allow_https_downgrade", "allowHttpsDowngrade"),
        ("allow_relative_redirects", "allowRelativeRedirects"),
        ("max_url_length", "maxUrlLength"),
    )
    out: dict[str, Any] = {}
    for snake, camel in field_aliases:
        has_snake = snake in policy
        has_camel = camel in policy
        if has_snake and has_camel:
            errors.append(
                PolicyCompileError(
                    code="invalid_policy",
                    field=camel,
                    message=(
                        f'Ambiguous policy mapping: both "{snake}" and "{camel}" '
                        "were provided."
                    ),
                )
            )
            continue
        if has_snake:
            out[camel] = policy[snake]
        elif has_camel:
            out[camel] = policy[camel]
    return out


def compile_outbound_policy(
    policy: OutboundUrlPolicyInput = None,
    *,
    strict: bool = False,
) -> CompiledOutboundPolicyResult:
    """Compile and statically validate an outbound URL policy.

    Fails closed on malformed patterns, invalid CIDRs/protocols/ports/limits, and
    allow-vs-deny set contradictions (blockedHosts, blockedCidrs, default private/SSRF
    ranges when allow_private_networks is False, and sensitive TLDs when
    block_sensitive_tlds is True).

    Computes a deterministic cross-language identical SHA-256 `canonical_policy_hash`.
    """
    errors: list[PolicyCompileError] = []
    raw_fields = _extract_raw_policy_fields(policy, errors)
    if raw_fields is None:
        errors.append(
            PolicyCompileError(
                code="invalid_policy",
                field="policy",
                message="OutboundUrlPolicy must be a dataclass, mapping, or None.",
            )
        )
        if strict:
            raise OutboundPolicyCompileError(errors)
        return CompiledOutboundPolicyResult(ok=False, errors=tuple(errors))

    allow_private_networks = False
    if "allowPrivateNetworks" in raw_fields:
        val = raw_fields["allowPrivateNetworks"]
        if not isinstance(val, bool):
            errors.append(
                PolicyCompileError(
                    code="invalid_policy",
                    field="allowPrivateNetworks",
                    value=str(val),
                    message="allowPrivateNetworks must be a boolean.",
                )
            )
        else:
            allow_private_networks = val

    block_sensitive_tlds = False
    if "blockSensitiveTlds" in raw_fields:
        val = raw_fields["blockSensitiveTlds"]
        if not isinstance(val, bool):
            errors.append(
                PolicyCompileError(
                    code="invalid_policy",
                    field="blockSensitiveTlds",
                    value=str(val),
                    message="blockSensitiveTlds must be a boolean.",
                )
            )
        else:
            block_sensitive_tlds = val

    allow_https_downgrade = False
    if "allowHttpsDowngrade" in raw_fields:
        val = raw_fields["allowHttpsDowngrade"]
        if not isinstance(val, bool):
            errors.append(
                PolicyCompileError(
                    code="invalid_policy",
                    field="allowHttpsDowngrade",
                    value=str(val),
                    message="allowHttpsDowngrade must be a boolean.",
                )
            )
        else:
            allow_https_downgrade = val

    allow_relative_redirects = True
    if "allowRelativeRedirects" in raw_fields:
        val = raw_fields["allowRelativeRedirects"]
        if not isinstance(val, bool):
            errors.append(
                PolicyCompileError(
                    code="invalid_policy",
                    field="allowRelativeRedirects",
                    value=str(val),
                    message="allowRelativeRedirects must be a boolean.",
                )
            )
        else:
            allow_relative_redirects = val

    max_redirects = DEFAULT_MAX_REDIRECTS
    if "maxRedirects" in raw_fields:
        val = raw_fields["maxRedirects"]
        if (
            isinstance(val, bool)
            or not isinstance(val, int)
            or val < 0
            or val > _MAX_SAFE_POLICY_INT
        ):
            errors.append(
                PolicyCompileError(
                    code="invalid_max_redirects",
                    field="maxRedirects",
                    value=str(val),
                    message="maxRedirects must be a non-negative safe integer (0..9007199254740991).",
                )
            )
        else:
            max_redirects = val

    max_url_length = DEFAULT_MAX_URL_LENGTH
    if "maxUrlLength" in raw_fields:
        val = raw_fields["maxUrlLength"]
        if (
            isinstance(val, bool)
            or not isinstance(val, int)
            or val < 0
            or val > _MAX_SAFE_POLICY_INT
        ):
            errors.append(
                PolicyCompileError(
                    code="invalid_max_url_length",
                    field="maxUrlLength",
                    value=str(val),
                    message="maxUrlLength must be a non-negative safe integer (0..9007199254740991).",
                )
            )
        else:
            max_url_length = val

    parsed_protocols: list[str] = []
    if "allowedProtocols" in raw_fields:
        raw_protos = raw_fields["allowedProtocols"]
        if not _is_sequence_not_str(raw_protos):
            errors.append(
                PolicyCompileError(
                    code="invalid_protocol",
                    field="allowedProtocols",
                    message="allowedProtocols must be a sequence of scheme strings.",
                )
            )
        elif len(raw_protos) == 0:
            parsed_protocols.extend(DEFAULT_ALLOWED_PROTOCOLS)
        else:
            for proto in raw_protos:
                if (
                    not isinstance(proto, str)
                    or _PROTOCOL_PATTERN_RE.match(proto) is None
                ):
                    errors.append(
                        PolicyCompileError(
                            code="invalid_protocol",
                            field="allowedProtocols",
                            value=str(proto),
                            message=f'Invalid protocol "{proto}".',
                        )
                    )
                else:
                    lower = proto.lower()
                    parsed_protocols.append(
                        lower if lower.endswith(":") else f"{lower}:"
                    )
    else:
        parsed_protocols.extend(DEFAULT_ALLOWED_PROTOCOLS)

    normalized_ports: tuple[int, ...] | None = None
    if "allowedPorts" in raw_fields and raw_fields["allowedPorts"] is not None:
        raw_ports = raw_fields["allowedPorts"]
        if not _is_sequence_not_str(raw_ports):
            errors.append(
                PolicyCompileError(
                    code="invalid_port",
                    field="allowedPorts",
                    message="allowedPorts must be a sequence of TCP port integers (1..65535).",
                )
            )
        elif len(raw_ports) > 0:
            port_set: set[int] = set()
            for port in raw_ports:
                if (
                    isinstance(port, bool)
                    or not isinstance(port, int)
                    or port < 1
                    or port > 65535
                ):
                    errors.append(
                        PolicyCompileError(
                            code="invalid_port",
                            field="allowedPorts",
                            value=str(port),
                            message=f'Invalid port "{port}"; expected integer in 1..65535.',
                        )
                    )
                else:
                    port_set.add(port)
            normalized_ports = tuple(sorted(port_set))

    compiled_allowed: list[_CompiledHostPattern] = []
    if "allowedDomains" in raw_fields:
        raw_allowed = raw_fields["allowedDomains"]
        if not _is_sequence_not_str(raw_allowed):
            errors.append(
                PolicyCompileError(
                    code="malformed_domain_pattern",
                    field="allowedDomains",
                    message="allowedDomains must be a sequence of host, wildcard, IP, or CIDR patterns.",
                )
            )
        else:
            for entry in raw_allowed:
                parsed = _parse_strict_host_pattern(entry)
                if parsed is None:
                    errors.append(
                        PolicyCompileError(
                            code="malformed_domain_pattern",
                            field="allowedDomains",
                            value=str(entry),
                            message=f'Malformed allowedDomains pattern "{entry}".',
                        )
                    )
                else:
                    compiled_allowed.append(parsed)

    compiled_blocked_hosts: list[_CompiledHostPattern] = []
    if "blockedHosts" in raw_fields:
        raw_blocked = raw_fields["blockedHosts"]
        if not _is_sequence_not_str(raw_blocked):
            errors.append(
                PolicyCompileError(
                    code="malformed_blocked_host",
                    field="blockedHosts",
                    message="blockedHosts must be a sequence of host, wildcard, IP, or CIDR patterns.",
                )
            )
        else:
            for entry in raw_blocked:
                parsed = _parse_strict_host_pattern(entry)
                if parsed is None:
                    errors.append(
                        PolicyCompileError(
                            code="malformed_blocked_host",
                            field="blockedHosts",
                            value=str(entry),
                            message=f'Malformed blockedHosts pattern "{entry}".',
                        )
                    )
                else:
                    compiled_blocked_hosts.append(parsed)

    compiled_blocked_cidrs: list[ParsedCidr] = []
    if "blockedCidrs" in raw_fields:
        raw_cidrs = raw_fields["blockedCidrs"]
        if not _is_sequence_not_str(raw_cidrs):
            errors.append(
                PolicyCompileError(
                    code="invalid_cidr",
                    field="blockedCidrs",
                    message="blockedCidrs must be a sequence of IPv4/IPv6 CIDR strings.",
                )
            )
        else:
            for entry in raw_cidrs:
                parsed_cidr = (
                    _parse_strict_cidr(entry) if isinstance(entry, str) else None
                )
                if parsed_cidr is None:
                    errors.append(
                        PolicyCompileError(
                            code="invalid_cidr",
                            field="blockedCidrs",
                            value=str(entry),
                            message=f'Invalid CIDR entry "{entry}".',
                        )
                    )
                else:
                    compiled_blocked_cidrs.append(parsed_cidr)

    # Static allow-vs-deny set disjointness proofs
    for allow_entry in compiled_allowed:
        for block_entry in compiled_blocked_hosts:
            both_dns = allow_entry.kind in (
                "exact_host",
                "wildcard",
            ) and block_entry.kind in ("exact_host", "wildcard")
            both_ip = allow_entry.kind in ("ip", "cidr") and block_entry.kind in (
                "ip",
                "cidr",
            )
            if (both_dns and _compiled_dns_patterns_overlap(allow_entry, block_entry)) or (
                both_ip
                and allow_entry.cidr is not None
                and block_entry.cidr is not None
                and _cidrs_overlap(allow_entry.cidr, block_entry.cidr)
            ):
                errors.append(
                    PolicyCompileError(
                        code="allow_deny_conflict",
                        field="allowedDomains",
                        value=allow_entry.canonical,
                        conflict_with=f"blockedHosts:{block_entry.canonical}",
                        message=(
                            f'allowedDomains entry "{allow_entry.canonical}" overlaps '
                            f'blockedHosts entry "{block_entry.canonical}".'
                        ),
                    )
                )

        if allow_entry.kind in ("ip", "cidr") and allow_entry.cidr is not None:
            for blocked_cidr in compiled_blocked_cidrs:
                if _cidrs_overlap(allow_entry.cidr, blocked_cidr):
                    canon_blocked = _format_canonical_cidr(blocked_cidr)
                    errors.append(
                        PolicyCompileError(
                            code="allow_deny_conflict",
                            field="allowedDomains",
                            value=allow_entry.canonical,
                            conflict_with=f"blockedCidrs:{canon_blocked}",
                            message=(
                                f'allowedDomains entry "{allow_entry.canonical}" overlaps '
                                f'blockedCidrs entry "{canon_blocked}".'
                            ),
                        )
                    )

        if not allow_private_networks:
            if allow_entry.kind in ("exact_host", "wildcard"):
                default_blocked = _match_default_blocked_overlap(allow_entry)
                if default_blocked is not None:
                    errors.append(
                        PolicyCompileError(
                            code="allow_private_conflict",
                            field="allowedDomains",
                            value=allow_entry.canonical,
                            conflict_with=f"defaultBlockedHost:{default_blocked}",
                            message=(
                                f'allowedDomains entry "{allow_entry.canonical}" overlaps '
                                f'default SSRF-blocked host "{default_blocked}" while '
                                "allowPrivateNetworks is false."
                            ),
                        )
                    )
            elif allow_entry.cidr is not None:
                private_cidr = _match_private_cidr_overlap(allow_entry.cidr)
                if private_cidr is not None:
                    errors.append(
                        PolicyCompileError(
                            code="allow_private_conflict",
                            field="allowedDomains",
                            value=allow_entry.canonical,
                            conflict_with=f"privateCidr:{private_cidr}",
                            message=(
                                f'allowedDomains entry "{allow_entry.canonical}" overlaps '
                                f'private/reserved IP range "{private_cidr}" while '
                                "allowPrivateNetworks is false."
                            ),
                        )
                    )

        if block_sensitive_tlds and allow_entry.kind in ("exact_host", "wildcard"):
            assert allow_entry.host is not None and allow_entry.decoded_host is not None
            matched_tld = _match_sensitive_tld(
                allow_entry.host
            ) or _match_sensitive_tld(allow_entry.decoded_host)
            if matched_tld is not None:
                errors.append(
                    PolicyCompileError(
                        code="allow_sensitive_tld_conflict",
                        field="allowedDomains",
                        value=allow_entry.canonical,
                        conflict_with=f"sensitiveTld:{matched_tld}",
                        message=(
                            f'allowedDomains entry "{allow_entry.canonical}" conflicts '
                            f"with blockSensitiveTlds ({matched_tld})."
                        ),
                    )
                )

    if errors:
        if strict:
            raise OutboundPolicyCompileError(errors)
        return CompiledOutboundPolicyResult(ok=False, errors=tuple(errors))

    normalized = NormalizedOutboundUrlPolicy(
        allowed_domains=_sort_ascii(e.canonical for e in compiled_allowed),
        allowed_protocols=_sort_ascii(parsed_protocols),
        allowed_ports=normalized_ports,
        blocked_hosts=_sort_ascii(e.canonical for e in compiled_blocked_hosts),
        blocked_cidrs=_sort_ascii(
            _format_canonical_cidr(c) for c in compiled_blocked_cidrs
        ),
        allow_private_networks=allow_private_networks,
        block_sensitive_tlds=block_sensitive_tlds,
        max_redirects=max_redirects,
        allow_https_downgrade=allow_https_downgrade,
        allow_relative_redirects=allow_relative_redirects,
        max_url_length=max_url_length,
    )
    canonical_hash = _compute_canonical_policy_hash(normalized)

    return CompiledOutboundPolicyResult(
        ok=True,
        errors=(),
        normalized_policy=normalized,
        canonical_policy_hash=canonical_hash,
    )


def assert_compiled_outbound_policy(
    policy: OutboundUrlPolicyInput = None,
) -> CompiledOutboundPolicyResult:
    """Strict helper that compiles an outbound URL policy and raises
    `OutboundPolicyCompileError` on any malformed pattern or allow-vs-deny contradiction.
    """
    return compile_outbound_policy(policy, strict=True)
