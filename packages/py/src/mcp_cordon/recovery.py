"""SteerGen-style concise, actionable, strictly zero-echo recovery hints
for every mcp-cordon policy denial and security guard rejection.

Strictly zero runtime dependencies (Python stdlib only).
Zero-echo invariant: NEVER interpolates user-controlled inputs, URLs, hostnames,
private IPs, file paths, secret tokens, headers, or untrusted payload text.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Mapping

#: Canonical catalog of static, concise, zero-echo recovery hints keyed by reason/code.
#: Kept byte-for-byte identical between Python and TypeScript implementations.
RECOVERY_HINTS: Mapping[str, str] = MappingProxyType(
    {
        # Outbound network / SSRF
        "ssrf_blocked": (
            "Target resolves to a private, loopback, or metadata network; "
            "use an approved public HTTPS endpoint."
        ),
        "domain_not_allowed": (
            "Add target host to allowlist policy or use an approved public HTTPS endpoint."
        ),
        "egress_allowlist_empty": (
            "Configure allowedDomains in outbound policy or use an approved public HTTPS endpoint."
        ),
        "host_blocked": (
            "Target host or TLD is explicitly blocked by policy; "
            "use an approved public HTTPS endpoint."
        ),
        "protocol_not_allowed": (
            "Use an explicitly allowlisted transport scheme such as https://."
        ),
        "protocol_downgrade": (
            "Preserve HTTPS across redirects; do not downgrade from https:// to http://."
        ),
        "port_not_allowed": (
            "Use a standard or explicitly allowlisted destination port."
        ),
        "userinfo_not_allowed": (
            "Remove embedded userinfo from the URL and supply authentication via approved headers."
        ),
        "encoding_smuggling": (
            "Send a clean ASCII URL without malformed or control-character percent-encoding."
        ),
        "invalid_url": (
            "Provide a well-formed absolute ASCII HTTPS URL within the maximum length limit."
        ),
        "egress_relative_redirect_not_allowed": (
            "Return an absolute allowlisted HTTPS URL in the redirect Location header."
        ),
        "invalid_host": (
            "Provide a valid public ASCII hostname without trailing dots, "
            "malformed IP literals, or IPv6 zone IDs."
        ),
        "invalid_ip": (
            "Provide a valid public IP address without IPv6 zone IDs or obfuscated notation."
        ),
        "dns_resolution_empty": (
            "Verify the hostname resolves to a reachable public IP address before retrying."
        ),
        "max_redirects_exceeded": (
            "Reduce redirect hops or request the final allowlisted destination URL directly."
        ),
        "redirect_loop": (
            "Break the redirect cycle and request the canonical allowlisted destination URL."
        ),
        "invalid_header_name": (
            "Provide valid RFC 9110 ASCII HTTP header names without whitespace or control characters."
        ),
        "invalid_header_value": (
            "Provide valid ASCII HTTP header values matching the target host "
            "without CR/LF or control characters."
        ),
        "egress_host_header_mismatch": (
            "Omit the Host header or set it to match the validated destination hostname and port."
        ),
        # Download & payload inspection
        "executable_magic": (
            "Use a non-executable document, image, or text/JSON format within max_bytes."
        ),
        "dangerous_extension": (
            "Use a non-executable file extension such as .txt, .json, .pdf, or .png."
        ),
        "dangerous_content_type": (
            "Use a non-executable Content-Type such as text/plain, application/json, or application/pdf."
        ),
        "content_mismatch": (
            "Ensure the filename extension, Content-Type header, and payload magic bytes "
            "match a safe format."
        ),
        "archive_bomb": (
            "Provide a safe archive or uncompressed payload within uncompressed size, "
            "compression ratio, and entry limits."
        ),
        "zip_slip": (
            "Remove path traversal, absolute paths, drive letters, and control or bidi "
            "characters from archive entry names."
        ),
        "archive_content": (
            "Convert or extract the archive to an allowlisted non-executable format, "
            "or explicitly permit archives in policy."
        ),
        "ole_compound_content": (
            "Convert legacy OLE compound documents to a modern non-macro format such as PDF or JSON."
        ),
        "max_bytes_exceeded": (
            "Reduce payload size to fit within the configured max_bytes limit."
        ),
        "invalid_size": (
            "Supply a valid non-negative byte length within the configured max_bytes limit."
        ),
        "invalid_filename": (
            "Use a simple ASCII basename without path separators, traversal, NUL, "
            "control, or bidi characters."
        ),
        "content_type_not_allowed": (
            "Supply a payload whose Content-Type is in the configured allowedContentTypes allowlist."
        ),
        "extension_not_allowed": (
            "Use a filename whose extension is in the configured allowedExtensions allowlist."
        ),
        "download_symlink_target": (
            "Write downloads to a non-symlink filename confined inside the approved target directory."
        ),
        # Prompt injection & untrusted data boundary
        "injection": (
            "Wrap external payload as untrusted data and strip control, bidi, or boundary-tag characters."
        ),
        "pi_chat_template_tokens": (
            "Strip or escape LLM chat-template control tokens and wrap external text as untrusted data."
        ),
        "pi_xml_boundary_break": (
            "Escape or remove boundary XML tags and wrap external text as untrusted data."
        ),
        "pi_unicode_bidi_override": (
            "Strip invisible Unicode bidirectional override characters before processing external text."
        ),
        "pi_unicode_tag_smuggling": (
            "Strip invisible Unicode tag characters before processing external text."
        ),
        "pi_control_char_smuggling": (
            "Strip NUL, vertical tab, form feed, and non-printable control characters from external text."
        ),
        # Path & project confinement
        "null_byte": (
            "Remove NUL bytes and control characters from the file path."
        ),
        "outside_allow_roots": (
            "Use a real file path confined within the configured allowed root directories."
        ),
        "denied_glob": (
            "Do not access sensitive credential or configuration files; "
            "target a non-sensitive workspace path."
        ),
        "excluded_project": (
            "Target a file outside excluded project directories."
        ),
        "symlink_loop": (
            "Use a non-looping real file path inside an allowed root directory."
        ),
        "invalid_uri": (
            "Provide a valid UTF-8 local path or file:// URI without control characters or traversal."
        ),
        "path_too_long": (
            "Shorten the path to stay within the configured maximum path length."
        ),
        "max_depth_exceeded": (
            "Flatten deeply nested request structures below the maximum inspection depth."
        ),
        # Tool policy, contracts, secrets, size
        "tool_denied": (
            "Invoke a permitted tool that is not matched by the tool denylist."
        ),
        "tool_not_in_allowlist": (
            "Invoke an explicitly allowlisted tool permitted by the active policy."
        ),
        "tool_invalid_name": (
            "Provide a non-empty valid tool name string permitted by policy."
        ),
        "unknown_arg_key": (
            "Remove unrecognized argument keys and pass only parameters declared in the tool contract."
        ),
        "max_response_bytes": (
            "Narrow the request scope or paginate output so the response fits within max_response_bytes."
        ),
        "max_line_bytes": (
            "Split or shrink the JSON-RPC message line so it fits within max_line_bytes."
        ),
        "secret": (
            "Remove credentials, API keys, tokens, or private keys from arguments and outputs before retrying."
        ),
        "invalid_message": (
            "Send a well-formed JSON-RPC 2.0 object matching the MCP schema."
        ),
        "invalid_batch": (
            "Send a non-empty JSON-RPC batch within the maximum allowed batch size."
        ),
        # Capability contracts
        "CAP_CONTRACT_INVALID": (
            "Supply a valid capability contract configuration before executing tool calls."
        ),
        "CAP_INVOCATION_INVALID": (
            "Provide a well-formed tool invocation with a valid toolName and plain-object arguments."
        ),
        "CAP_PROTOTYPE_POLLUTION_DENIED": (
            "Remove reserved prototype keys (__proto__, constructor, prototype) from arguments."
        ),
        "CAP_DEPTH_LIMIT_EXCEEDED": (
            "Flatten nested argument structures and keep payload size within contract limits."
        ),
        "CAP_TOOL_DENIED": (
            "Invoke a tool that is not explicitly denied by the capability contract."
        ),
        "CAP_TOOL_NOT_ALLOWED": (
            "Add the tool to allowedTools or invoke an explicitly allowlisted tool."
        ),
        "CAP_ARG_KEY_NOT_ALLOWED": (
            "Remove unrecognized argument keys and supply only contract-declared parameters."
        ),
        "CAP_ACTION_NOT_ALLOWED": (
            "Use an approved action class permitted by the capability contract."
        ),
        "CAP_SECRET_PATH_DENIED": (
            "Do not access credential or secret files; target a non-sensitive allowed workspace path."
        ),
        "CAP_SECRET_EXFIL_DENIED": (
            "Remove secrets or credentials from tool arguments before retrying."
        ),
        "CAP_PATH_NOT_ALLOWED": (
            "Configure allowedReadPaths or allowedWritePaths, or avoid filesystem path arguments."
        ),
        "CAP_PATH_OUTSIDE_ROOTS": (
            "Use a canonical file path strictly inside the contract allowed path roots."
        ),
        "CAP_EGRESS_HOST_NOT_ALLOWED": (
            "Add target host to allowedOutboundHosts or use an approved public HTTPS endpoint."
        ),
        "CAP_EGRESS_PROTOCOL_NOT_ALLOWED": (
            "Use an allowlisted outbound URL scheme such as https://."
        ),
        "CAP_EGRESS_SSRF_BLOCKED": (
            "Target resolves to a private, loopback, or metadata network; "
            "use an approved public HTTPS endpoint."
        ),
        "CAP_EGRESS_URL_INVALID": (
            "Provide a well-formed absolute ASCII HTTPS URL without userinfo or control characters."
        ),
        "CAP_DOWNLOAD_DENIED": (
            "Use a non-executable allowlisted download format within max_bytes, or disable downloads."
        ),
        "CAP_TAINT_INVALID": (
            "Preserve intact untrusted_origin taint metadata without mutating tags, hops, or digests."
        ),
        "CAP_TAINTED_OUTBOUND_DENIED": (
            "Do not pass untrusted-origin data to outbound network calls unless explicitly permitted."
        ),
        "CAP_TAINTED_PRIVILEGED_DENIED": (
            "Do not pass untrusted-origin data to exec, write, secret, or privileged tool actions."
        ),
        # Taint verification
        "TAINT_METADATA_MISSING": (
            "Attach valid taint metadata to the payload before crossing a verified boundary."
        ),
        "TAINT_METADATA_INVALID": (
            "Supply schema-valid taint metadata with valid trustTier, origins, hops, and digest."
        ),
        "TAINT_ORIGIN_DOWNGRADE_DENIED": (
            "Preserve untrusted_origin taint monotonically; never downgrade untrusted data to trusted."
        ),
        "TAINT_TRUST_FORGERY_DENIED": (
            "Do not mark untrusted payloads or envelopes as trusted; "
            "propagate taint via merge/propagate helpers."
        ),
        "TAINT_DIGEST_MISMATCH": (
            "Recompute taint metadata via tag/propagate/handoff helpers "
            "without altering signed fields or payload."
        ),
        "TAINT_SPOOF_DETECTED": (
            "Remove forged taint markers and wrap external content with official untrusted envelope helpers."
        ),
        "TAINT_HOP_CHAIN_INVALID": (
            "Append hops monotonically using propagateTaint or handoffTaintedPayload without reordering."
        ),
        "TAINT_LIMIT_EXCEEDED": (
            "Reduce taint nesting depth, hop count, origin count, or tag count within configured limits."
        ),
        # Repo-lane & sink isolation
        "LANE_POLICY_INVALID_FAIL_CLOSED": (
            "Fix the lane isolation policy or stack configuration file "
            "so it parses cleanly and defines valid sinks."
        ),
        "LANE_ISOLATION_DENIED": (
            "Use paths, repositories, and remotes belonging to an allowed lane for the target sink."
        ),
        "LANE_UNRESOLVED_FAIL_CLOSED": (
            "Provide an explicit verifiable workspace path or allowed lane context for the restricted sink."
        ),
        # Generic fallback
        "default": (
            "Adjust the request to satisfy the active mcp-cordon security policy and retry."
        ),
    }
)

_CATEGORY_FALLBACKS: Mapping[str, str] = MappingProxyType(
    {
        "egress": RECOVERY_HINTS["domain_not_allowed"],
        "download": RECOVERY_HINTS["executable_magic"],
        "injection": RECOVERY_HINTS["injection"],
        "path": RECOVERY_HINTS["outside_allow_roots"],
        "project": RECOVERY_HINTS["excluded_project"],
        "secret": RECOVERY_HINTS["secret"],
        "size": RECOVERY_HINTS["max_response_bytes"],
        "tool": RECOVERY_HINTS["tool_not_in_allowlist"],
        "lane": RECOVERY_HINTS["LANE_ISOLATION_DENIED"],
        "taint": RECOVERY_HINTS["TAINT_METADATA_INVALID"],
        "capability": RECOVERY_HINTS["CAP_TOOL_NOT_ALLOWED"],
    }
)


def sanitize_public_rule_id(rule_id: str | None) -> str:
    """Strip colon-delimited detail suffixes so outward-facing error messages stay strictly zero-echo.

    Preserves policy-configured `tool_denied:<glob>` for backward-compatible tool-policy messages.
    """
    if not isinstance(rule_id, str) or not rule_id:
        return "policy_denied"
    if ":" not in rule_id:
        return rule_id
    base = rule_id.split(":", 1)[0]
    if base == "tool_denied":
        return rule_id
    return base


def resolve_recovery_hint(
    *,
    category: str | None = None,
    reason: str | None = None,
    rule_id: str | None = None,
) -> str:
    """Resolve a concise, actionable, strictly zero-echo SteerGen recovery hint."""
    if isinstance(rule_id, str) and rule_id:
        rule_base = rule_id.split(":", 1)[0]
        exact = RECOVERY_HINTS.get(rule_base)
        if exact is not None:
            return exact

        if rule_base in (
            "download_invalid_archive_limits",
            "download_invalid_max_bytes",
            "download_invalid_size",
        ):
            return RECOVERY_HINTS["invalid_size"]
        if rule_base in ("download_invalid_target_root", "download_write_failed"):
            return RECOVERY_HINTS["outside_allow_roots"]
        if rule_base == "download_symlink_target":
            return RECOVERY_HINTS["download_symlink_target"]
        if rule_base.startswith("download_archive_bomb"):
            return RECOVERY_HINTS["archive_bomb"]
        if rule_base.startswith("download_zip_slip"):
            return RECOVERY_HINTS["zip_slip"]
        if rule_base.startswith("download_executable_magic"):
            return RECOVERY_HINTS["executable_magic"]
        if rule_base.startswith("download_dangerous_extension"):
            return RECOVERY_HINTS["dangerous_extension"]
        if rule_base.startswith("download_dangerous_content_type"):
            return RECOVERY_HINTS["dangerous_content_type"]
        if (
            rule_base.startswith("download_mismatch")
            or rule_base.startswith("download_magic_mismatch")
            or rule_base.startswith("download_text_binary_mismatch")
            or rule_base == "download_archive_document_mismatch"
        ):
            return RECOVERY_HINTS["content_mismatch"]
        if rule_base.startswith("download_max_bytes_exceeded"):
            return RECOVERY_HINTS["max_bytes_exceeded"]
        if rule_base.startswith("download_content_type_not_allowed"):
            return RECOVERY_HINTS["content_type_not_allowed"]
        if rule_base.startswith("download_extension_not_allowed"):
            return RECOVERY_HINTS["extension_not_allowed"]
        if rule_base.startswith("download_archive"):
            return RECOVERY_HINTS["archive_content"]
        if rule_base.startswith("download_ole"):
            return RECOVERY_HINTS["ole_compound_content"]
        if (
            rule_base.startswith("download_invalid_filename")
            or rule_base.startswith("download_null_byte")
            or rule_base.startswith("download_control_char")
            or rule_base.startswith("download_bidi")
            or rule_base.startswith("download_path_traversal")
            or rule_base.startswith("download_unicode_spoof")
            or rule_base.startswith("download_encoded_")
            or rule_base.startswith("download_windows_")
            or rule_base == "download_invalid_content_disposition"
        ):
            return RECOVERY_HINTS["invalid_filename"]

        if (
            rule_base.startswith("egress_ssrf")
            or rule_base.startswith("egress_dns_egress_ssrf")
            or rule_base.startswith("egress_cname_egress_ssrf")
            or rule_base.startswith("egress_cname_ssrf")
            or rule_base.startswith("egress_blocked_cidr")
            or rule_base.startswith("egress_dns_egress_blocked_cidr")
            or rule_base.startswith("egress_cname_egress_blocked_cidr")
        ):
            return RECOVERY_HINTS["ssrf_blocked"]
        if rule_base.startswith("egress_protocol_not_allowed"):
            return RECOVERY_HINTS["protocol_not_allowed"]
        if rule_base == "egress_https_downgrade_blocked":
            return RECOVERY_HINTS["protocol_downgrade"]
        if rule_base.startswith("egress_port_"):
            return RECOVERY_HINTS["port_not_allowed"]
        if rule_base == "egress_userinfo_not_allowed":
            return RECOVERY_HINTS["userinfo_not_allowed"]
        if rule_base == "egress_encoding_smuggling":
            return RECOVERY_HINTS["encoding_smuggling"]
        if (
            rule_base.startswith("egress_host_blocked")
            or rule_base.startswith("egress_sensitive_tld")
            or rule_base.startswith("egress_cname_host_blocked")
            or rule_base.startswith("egress_cname_sensitive_tld")
        ):
            return RECOVERY_HINTS["host_blocked"]
        if rule_base == "egress_domain_not_allowed":
            return RECOVERY_HINTS["domain_not_allowed"]
        if rule_base.startswith("egress_max_redirects") or rule_base == "egress_invalid_max_redirects":
            return RECOVERY_HINTS["max_redirects_exceeded"]
        if rule_base == "egress_redirect_loop":
            return RECOVERY_HINTS["redirect_loop"]
        if rule_base.startswith("egress_dns_"):
            return RECOVERY_HINTS["dns_resolution_empty"]
        if rule_base == "egress_max_depth_exceeded":
            return RECOVERY_HINTS["max_depth_exceeded"]
        if rule_base.startswith("egress_invalid_header_name") or rule_base == "egress_invalid_headers_object":
            return RECOVERY_HINTS["invalid_header_name"]
        if rule_base.startswith("egress_invalid_header_value"):
            return RECOVERY_HINTS["invalid_header_value"]
        if (
            rule_base.startswith("egress_invalid_ipv6")
            or rule_base.startswith("egress_ipv6_zone_id")
            or rule_base.startswith("egress_invalid_host")
            or rule_base.startswith("egress_empty_host")
            or rule_base.startswith("egress_non_ascii_host")
            or rule_base.startswith("egress_trailing_dot")
            or rule_base.startswith("egress_invalid_punycode")
            or rule_base.startswith("egress_punycode_")
            or rule_base.startswith("egress_cname_")
            or rule_base.startswith("egress_invalid_cname")
            or rule_base.startswith("egress_max_cname_depth")
        ):
            return RECOVERY_HINTS["invalid_host"]
        if rule_base in (
            "egress_invalid_ip",
            "egress_invalid_resolved_ip",
            "egress_invalid_pinned_ip",
            "egress_resolved_ip_zone_id_not_allowed",
        ):
            return RECOVERY_HINTS["invalid_ip"]
        if rule_base.startswith("egress_"):
            return RECOVERY_HINTS["invalid_url"]

        if rule_base.startswith("pi_"):
            return RECOVERY_HINTS["injection"]
        if rule_base in ("untrusted_max_depth_exceeded", "max_scan_depth_exceeded"):
            return RECOVERY_HINTS["max_depth_exceeded"]
        if rule_base == "secret_detected":
            return RECOVERY_HINTS["secret"]
        if rule_base == "path_null_byte":
            return RECOVERY_HINTS["null_byte"]
        if rule_base in ("path_outside_allow_roots", "path_unresolvable"):
            return RECOVERY_HINTS["outside_allow_roots"]
        if rule_base == "path_symlink_loop":
            return RECOVERY_HINTS["symlink_loop"]
        if rule_base in (
            "path_invalid_uri",
            "path_encoded_traversal",
            "path_invalid_encoding",
            "path_unicode_compatibility",
        ):
            return RECOVERY_HINTS["invalid_uri"]
        if rule_base == "path_too_long":
            return RECOVERY_HINTS["path_too_long"]
        if rule_base == "path_max_depth_exceeded":
            return RECOVERY_HINTS["max_depth_exceeded"]
        if rule_base.startswith("deny_glob"):
            return RECOVERY_HINTS["denied_glob"]
        if rule_base.startswith("exclude_project"):
            return RECOVERY_HINTS["excluded_project"]

    if isinstance(reason, str) and reason:
        exact_reason = RECOVERY_HINTS.get(reason)
        if exact_reason is not None:
            return exact_reason

    if isinstance(category, str) and category:
        fallback = _CATEGORY_FALLBACKS.get(category)
        if fallback is not None:
            return fallback

    return RECOVERY_HINTS["default"]
