/**
 * SteerGen-style concise, actionable, strictly zero-echo recovery hints
 * for every mcp-cordon policy denial and security guard rejection.
 *
 * Strictly zero runtime dependencies.
 * Zero-echo invariant: NEVER interpolates user-controlled inputs, URLs, hostnames,
 * private IPs, file paths, secret tokens, headers, or untrusted payload text.
 */

export interface RecoveryHintQuery {
  /** Guard category (e.g. 'egress', 'download', 'injection', 'path', 'tool', 'secret', 'size', 'lane', 'capability', 'taint'). */
  category?: string;
  /** Structured denial reason or error code (e.g. 'ssrf_blocked', 'executable_magic', 'CAP_EGRESS_SSRF_BLOCKED'). */
  reason?: string;
  /** Specific rule identifier (e.g. 'egress_ssrf_loopback:127.0.0.0/8', 'pi_chat_template_tokens'). */
  ruleId?: string;
}

/**
 * Canonical catalog of static, concise, zero-echo recovery hints keyed by reason/code.
 * Kept byte-for-byte identical between TypeScript and Python implementations.
 */
export const RECOVERY_HINTS: Readonly<Record<string, string>> = Object.freeze({
  // Outbound network / SSRF
  ssrf_blocked:
    'Target resolves to a private, loopback, or metadata network; use an approved public HTTPS endpoint.',
  domain_not_allowed:
    'Add target host to allowlist policy or use an approved public HTTPS endpoint.',
  egress_allowlist_empty:
    'Configure allowedDomains in outbound policy or use an approved public HTTPS endpoint.',
  host_blocked:
    'Target host or TLD is explicitly blocked by policy; use an approved public HTTPS endpoint.',
  protocol_not_allowed:
    'Use an explicitly allowlisted transport scheme such as https://.',
  protocol_downgrade:
    'Preserve HTTPS across redirects; do not downgrade from https:// to http://.',
  port_not_allowed:
    'Use a standard or explicitly allowlisted destination port.',
  userinfo_not_allowed:
    'Remove embedded userinfo from the URL and supply authentication via approved headers.',
  encoding_smuggling:
    'Send a clean ASCII URL without malformed or control-character percent-encoding.',
  invalid_url:
    'Provide a well-formed absolute ASCII HTTPS URL within the maximum length limit.',
  egress_relative_redirect_not_allowed:
    'Return an absolute allowlisted HTTPS URL in the redirect Location header.',
  invalid_host:
    'Provide a valid public ASCII hostname without trailing dots, malformed IP literals, or IPv6 zone IDs.',
  invalid_ip:
    'Provide a valid public IP address without IPv6 zone IDs or obfuscated notation.',
  dns_resolution_empty:
    'Verify the hostname resolves to a reachable public IP address before retrying.',
  max_redirects_exceeded:
    'Reduce redirect hops or request the final allowlisted destination URL directly.',
  redirect_loop:
    'Break the redirect cycle and request the canonical allowlisted destination URL.',
  invalid_header_name:
    'Provide valid RFC 9110 ASCII HTTP header names without whitespace or control characters.',
  invalid_header_value:
    'Provide valid ASCII HTTP header values matching the target host without CR/LF or control characters.',
  egress_host_header_mismatch:
    'Omit the Host header or set it to match the validated destination hostname and port.',

  // Download & payload inspection
  executable_magic:
    'Use a non-executable document, image, or text/JSON format within max_bytes.',
  dangerous_extension:
    'Use a non-executable file extension such as .txt, .json, .pdf, or .png.',
  dangerous_content_type:
    'Use a non-executable Content-Type such as text/plain, application/json, or application/pdf.',
  content_mismatch:
    'Ensure the filename extension, Content-Type header, and payload magic bytes match a safe format.',
  archive_bomb:
    'Provide a safe archive or uncompressed payload within uncompressed size, compression ratio, and entry limits.',
  zip_slip:
    'Remove path traversal, absolute paths, drive letters, and control or bidi characters from archive entry names.',
  archive_content:
    'Convert or extract the archive to an allowlisted non-executable format, or explicitly permit archives in policy.',
  ole_compound_content:
    'Convert legacy OLE compound documents to a modern non-macro format such as PDF or JSON.',
  max_bytes_exceeded:
    'Reduce payload size to fit within the configured max_bytes limit.',
  invalid_size:
    'Supply a valid non-negative byte length within the configured max_bytes limit.',
  invalid_filename:
    'Use a simple ASCII basename without path separators, traversal, NUL, control, or bidi characters.',
  content_type_not_allowed:
    'Supply a payload whose Content-Type is in the configured allowedContentTypes allowlist.',
  extension_not_allowed:
    'Use a filename whose extension is in the configured allowedExtensions allowlist.',
  download_symlink_target:
    'Write downloads to a non-symlink filename confined inside the approved target directory.',

  // Prompt injection & untrusted data boundary
  injection:
    'Wrap external payload as untrusted data and strip control, bidi, or boundary-tag characters.',
  pi_chat_template_tokens:
    'Strip or escape LLM chat-template control tokens and wrap external text as untrusted data.',
  pi_xml_boundary_break:
    'Escape or remove boundary XML tags and wrap external text as untrusted data.',
  pi_unicode_bidi_override:
    'Strip invisible Unicode bidirectional override characters before processing external text.',
  pi_unicode_tag_smuggling:
    'Strip invisible Unicode tag characters before processing external text.',
  pi_control_char_smuggling:
    'Strip NUL, vertical tab, form feed, and non-printable control characters from external text.',

  // Path & project confinement
  null_byte:
    'Remove NUL bytes and control characters from the file path.',
  outside_allow_roots:
    'Use a real file path confined within the configured allowed root directories.',
  denied_glob:
    'Do not access sensitive credential or configuration files; target a non-sensitive workspace path.',
  excluded_project:
    'Target a file outside excluded project directories.',
  symlink_loop:
    'Use a non-looping real file path inside an allowed root directory.',
  invalid_uri:
    'Provide a valid UTF-8 local path or file:// URI without control characters or traversal.',
  path_too_long:
    'Shorten the path to stay within the configured maximum path length.',
  max_depth_exceeded:
    'Flatten deeply nested request structures below the maximum inspection depth.',

  // Tool policy, contracts, secrets, size
  tool_denied:
    'Invoke a permitted tool that is not matched by the tool denylist.',
  tool_not_in_allowlist:
    'Invoke an explicitly allowlisted tool permitted by the active policy.',
  tool_invalid_name:
    'Provide a non-empty valid tool name string permitted by policy.',
  unknown_arg_key:
    'Remove unrecognized argument keys and pass only parameters declared in the tool contract.',
  max_response_bytes:
    'Narrow the request scope or paginate output so the response fits within max_response_bytes.',
  max_line_bytes:
    'Split or shrink the JSON-RPC message line so it fits within max_line_bytes.',
  secret:
    'Remove credentials, API keys, tokens, or private keys from arguments and outputs before retrying.',
  invalid_message:
    'Send a well-formed JSON-RPC 2.0 object matching the MCP schema.',
  invalid_batch:
    'Send a non-empty JSON-RPC batch within the maximum allowed batch size.',

  // Capability contracts
  CAP_CONTRACT_INVALID:
    'Supply a valid capability contract configuration before executing tool calls.',
  CAP_INVOCATION_INVALID:
    'Provide a well-formed tool invocation with a valid toolName and plain-object arguments.',
  CAP_PROTOTYPE_POLLUTION_DENIED:
    'Remove reserved prototype keys (__proto__, constructor, prototype) from arguments.',
  CAP_DEPTH_LIMIT_EXCEEDED:
    'Flatten nested argument structures and keep payload size within contract limits.',
  CAP_TOOL_DENIED:
    'Invoke a tool that is not explicitly denied by the capability contract.',
  CAP_TOOL_NOT_ALLOWED:
    'Add the tool to allowedTools or invoke an explicitly allowlisted tool.',
  CAP_ARG_KEY_NOT_ALLOWED:
    'Remove unrecognized argument keys and supply only contract-declared parameters.',
  CAP_ACTION_NOT_ALLOWED:
    'Use an approved action class permitted by the capability contract.',
  CAP_SECRET_PATH_DENIED:
    'Do not access credential or secret files; target a non-sensitive allowed workspace path.',
  CAP_SECRET_EXFIL_DENIED:
    'Remove secrets or credentials from tool arguments before retrying.',
  CAP_PATH_NOT_ALLOWED:
    'Configure allowedReadPaths or allowedWritePaths, or avoid filesystem path arguments.',
  CAP_PATH_OUTSIDE_ROOTS:
    'Use a canonical file path strictly inside the contract allowed path roots.',
  CAP_EGRESS_HOST_NOT_ALLOWED:
    'Add target host to allowedOutboundHosts or use an approved public HTTPS endpoint.',
  CAP_EGRESS_PROTOCOL_NOT_ALLOWED:
    'Use an allowlisted outbound URL scheme such as https://.',
  CAP_EGRESS_SSRF_BLOCKED:
    'Target resolves to a private, loopback, or metadata network; use an approved public HTTPS endpoint.',
  CAP_EGRESS_URL_INVALID:
    'Provide a well-formed absolute ASCII HTTPS URL without userinfo or control characters.',
  CAP_DOWNLOAD_DENIED:
    'Use a non-executable allowlisted download format within max_bytes, or disable downloads.',
  CAP_TAINT_INVALID:
    'Preserve intact untrusted_origin taint metadata without mutating tags, hops, or digests.',
  CAP_TAINTED_OUTBOUND_DENIED:
    'Do not pass untrusted-origin data to outbound network calls unless explicitly permitted.',
  CAP_TAINTED_PRIVILEGED_DENIED:
    'Do not pass untrusted-origin data to exec, write, secret, or privileged tool actions.',

  // Taint verification
  TAINT_METADATA_MISSING:
    'Attach valid taint metadata to the payload before crossing a verified boundary.',
  TAINT_METADATA_INVALID:
    'Supply schema-valid taint metadata with valid trustTier, origins, hops, and digest.',
  TAINT_ORIGIN_DOWNGRADE_DENIED:
    'Preserve untrusted_origin taint monotonically; never downgrade untrusted data to trusted.',
  TAINT_TRUST_FORGERY_DENIED:
    'Do not mark untrusted payloads or envelopes as trusted; propagate taint via merge/propagate helpers.',
  TAINT_DIGEST_MISMATCH:
    'Recompute taint metadata via tag/propagate/handoff helpers without altering signed fields or payload.',
  TAINT_SPOOF_DETECTED:
    'Remove forged taint markers and wrap external content with official untrusted envelope helpers.',
  TAINT_HOP_CHAIN_INVALID:
    'Append hops monotonically using propagateTaint or handoffTaintedPayload without reordering.',
  TAINT_LIMIT_EXCEEDED:
    'Reduce taint nesting depth, hop count, origin count, or tag count within configured limits.',

  // Repo-lane & sink isolation
  LANE_POLICY_INVALID_FAIL_CLOSED:
    'Fix the lane isolation policy or stack configuration file so it parses cleanly and defines valid sinks.',
  LANE_ISOLATION_DENIED:
    'Use paths, repositories, and remotes belonging to an allowed lane for the target sink.',
  LANE_UNRESOLVED_FAIL_CLOSED:
    'Provide an explicit verifiable workspace path or allowed lane context for the restricted sink.',

  // Generic fallback
  default:
    'Adjust the request to satisfy the active mcp-cordon security policy and retry.',
});

export function sanitizePublicRuleId(ruleId: string | undefined): string {
  if (typeof ruleId !== 'string' || ruleId.length === 0) {
    return 'policy_denied';
  }
  const colonIdx = ruleId.indexOf(':');
  if (colonIdx === -1) {
    return ruleId;
  }
  const base = ruleId.slice(0, colonIdx);
  // Preserve policy-configured tool_denied:<glob> for backward-compatible tool-policy error messages,
  // while stripping all other colon-delimited detail suffixes so user-controlled values never leak.
  if (base === 'tool_denied') {
    return ruleId;
  }
  return base;
}

/**
 * Resolves a concise, actionable, strictly zero-echo SteerGen recovery hint for any
 * mcp-cordon policy denial, guard rejection, or security violation.
 */
export function resolveRecoveryHint(query: RecoveryHintQuery): string {
  const { category, reason, ruleId } = query;

  // 1. Exact ruleId match (most specific, e.g. pi_chat_template_tokens, egress_allowlist_empty)
  if (typeof ruleId === 'string' && ruleId.length > 0) {
    const colonIdx = ruleId.indexOf(':');
    const ruleBase = colonIdx === -1 ? ruleId : ruleId.slice(0, colonIdx);
    const exactRuleHint = RECOVERY_HINTS[ruleBase];
    if (exactRuleHint !== undefined) {
      return exactRuleHint;
    }

    // Rule-prefix mappings for structured families
    if (
      ruleBase === 'download_invalid_archive_limits' ||
      ruleBase === 'download_invalid_max_bytes' ||
      ruleBase === 'download_invalid_size'
    ) {
      return RECOVERY_HINTS['invalid_size']!;
    }
    if (ruleBase === 'download_invalid_target_root' || ruleBase === 'download_write_failed') {
      return RECOVERY_HINTS['outside_allow_roots']!;
    }
    if (ruleBase === 'download_symlink_target') {
      return RECOVERY_HINTS['download_symlink_target']!;
    }
    if (ruleBase.startsWith('download_archive_bomb')) {
      return RECOVERY_HINTS['archive_bomb']!;
    }
    if (ruleBase.startsWith('download_zip_slip')) {
      return RECOVERY_HINTS['zip_slip']!;
    }
    if (ruleBase.startsWith('download_executable_magic')) {
      return RECOVERY_HINTS['executable_magic']!;
    }
    if (ruleBase.startsWith('download_dangerous_extension')) {
      return RECOVERY_HINTS['dangerous_extension']!;
    }
    if (ruleBase.startsWith('download_dangerous_content_type')) {
      return RECOVERY_HINTS['dangerous_content_type']!;
    }
    if (
      ruleBase.startsWith('download_mismatch') ||
      ruleBase.startsWith('download_magic_mismatch') ||
      ruleBase.startsWith('download_text_binary_mismatch') ||
      ruleBase === 'download_archive_document_mismatch'
    ) {
      return RECOVERY_HINTS['content_mismatch']!;
    }
    if (ruleBase.startsWith('download_max_bytes_exceeded')) {
      return RECOVERY_HINTS['max_bytes_exceeded']!;
    }
    if (ruleBase.startsWith('download_content_type_not_allowed')) {
      return RECOVERY_HINTS['content_type_not_allowed']!;
    }
    if (ruleBase.startsWith('download_extension_not_allowed')) {
      return RECOVERY_HINTS['extension_not_allowed']!;
    }
    if (ruleBase.startsWith('download_archive')) {
      return RECOVERY_HINTS['archive_content']!;
    }
    if (ruleBase.startsWith('download_ole')) {
      return RECOVERY_HINTS['ole_compound_content']!;
    }
    if (
      ruleBase.startsWith('download_invalid_filename') ||
      ruleBase.startsWith('download_null_byte') ||
      ruleBase.startsWith('download_control_char') ||
      ruleBase.startsWith('download_bidi') ||
      ruleBase.startsWith('download_path_traversal') ||
      ruleBase.startsWith('download_unicode_spoof') ||
      ruleBase.startsWith('download_encoded_') ||
      ruleBase.startsWith('download_windows_') ||
      ruleBase === 'download_invalid_content_disposition'
    ) {
      return RECOVERY_HINTS['invalid_filename']!;
    }

    if (
      ruleBase.startsWith('egress_ssrf') ||
      ruleBase.startsWith('egress_dns_egress_ssrf') ||
      ruleBase.startsWith('egress_cname_egress_ssrf') ||
      ruleBase.startsWith('egress_cname_ssrf') ||
      ruleBase.startsWith('egress_blocked_cidr') ||
      ruleBase.startsWith('egress_dns_egress_blocked_cidr') ||
      ruleBase.startsWith('egress_cname_egress_blocked_cidr')
    ) {
      return RECOVERY_HINTS['ssrf_blocked']!;
    }
    if (ruleBase.startsWith('egress_protocol_not_allowed')) {
      return RECOVERY_HINTS['protocol_not_allowed']!;
    }
    if (ruleBase === 'egress_https_downgrade_blocked') {
      return RECOVERY_HINTS['protocol_downgrade']!;
    }
    if (ruleBase.startsWith('egress_port_')) {
      return RECOVERY_HINTS['port_not_allowed']!;
    }
    if (ruleBase === 'egress_userinfo_not_allowed') {
      return RECOVERY_HINTS['userinfo_not_allowed']!;
    }
    if (ruleBase === 'egress_encoding_smuggling') {
      return RECOVERY_HINTS['encoding_smuggling']!;
    }
    if (
      ruleBase.startsWith('egress_host_blocked') ||
      ruleBase.startsWith('egress_sensitive_tld') ||
      ruleBase.startsWith('egress_cname_host_blocked') ||
      ruleBase.startsWith('egress_cname_sensitive_tld')
    ) {
      return RECOVERY_HINTS['host_blocked']!;
    }
    if (ruleBase === 'egress_domain_not_allowed') {
      return RECOVERY_HINTS['domain_not_allowed']!;
    }
    if (ruleBase.startsWith('egress_max_redirects') || ruleBase === 'egress_invalid_max_redirects') {
      return RECOVERY_HINTS['max_redirects_exceeded']!;
    }
    if (ruleBase === 'egress_redirect_loop') {
      return RECOVERY_HINTS['redirect_loop']!;
    }
    if (ruleBase.startsWith('egress_dns_')) {
      return RECOVERY_HINTS['dns_resolution_empty']!;
    }
    if (ruleBase === 'egress_max_depth_exceeded') {
      return RECOVERY_HINTS['max_depth_exceeded']!;
    }
    if (ruleBase.startsWith('egress_invalid_header_name') || ruleBase === 'egress_invalid_headers_object') {
      return RECOVERY_HINTS['invalid_header_name']!;
    }
    if (ruleBase.startsWith('egress_invalid_header_value')) {
      return RECOVERY_HINTS['invalid_header_value']!;
    }
    if (
      ruleBase.startsWith('egress_invalid_ipv6') ||
      ruleBase.startsWith('egress_ipv6_zone_id') ||
      ruleBase.startsWith('egress_invalid_host') ||
      ruleBase.startsWith('egress_empty_host') ||
      ruleBase.startsWith('egress_non_ascii_host') ||
      ruleBase.startsWith('egress_trailing_dot') ||
      ruleBase.startsWith('egress_invalid_punycode') ||
      ruleBase.startsWith('egress_punycode_') ||
      ruleBase.startsWith('egress_cname_') ||
      ruleBase.startsWith('egress_invalid_cname') ||
      ruleBase.startsWith('egress_max_cname_depth')
    ) {
      return RECOVERY_HINTS['invalid_host']!;
    }
    if (
      ruleBase === 'egress_invalid_ip' ||
      ruleBase === 'egress_invalid_resolved_ip' ||
      ruleBase === 'egress_invalid_pinned_ip' ||
      ruleBase === 'egress_resolved_ip_zone_id_not_allowed'
    ) {
      return RECOVERY_HINTS['invalid_ip']!;
    }
    if (ruleBase.startsWith('egress_')) {
      return RECOVERY_HINTS['invalid_url']!;
    }

    if (ruleBase.startsWith('pi_')) {
      return RECOVERY_HINTS['injection']!;
    }
    if (
      ruleBase === 'untrusted_max_depth_exceeded' ||
      ruleBase === 'max_scan_depth_exceeded'
    ) {
      return RECOVERY_HINTS['max_depth_exceeded']!;
    }
    if (ruleBase === 'secret_detected') {
      return RECOVERY_HINTS['secret']!;
    }
    if (ruleBase === 'path_null_byte') {
      return RECOVERY_HINTS['null_byte']!;
    }
    if (ruleBase === 'path_outside_allow_roots' || ruleBase === 'path_unresolvable') {
      return RECOVERY_HINTS['outside_allow_roots']!;
    }
    if (ruleBase === 'path_symlink_loop') {
      return RECOVERY_HINTS['symlink_loop']!;
    }
    if (
      ruleBase === 'path_invalid_uri' ||
      ruleBase === 'path_encoded_traversal' ||
      ruleBase === 'path_invalid_encoding' ||
      ruleBase === 'path_unicode_compatibility'
    ) {
      return RECOVERY_HINTS['invalid_uri']!;
    }
    if (ruleBase === 'path_too_long') {
      return RECOVERY_HINTS['path_too_long']!;
    }
    if (ruleBase === 'path_max_depth_exceeded') {
      return RECOVERY_HINTS['max_depth_exceeded']!;
    }
    if (ruleBase.startsWith('deny_glob')) {
      return RECOVERY_HINTS['denied_glob']!;
    }
    if (ruleBase.startsWith('exclude_project')) {
      return RECOVERY_HINTS['excluded_project']!;
    }
  }

  // 2. Exact reason/code match
  if (typeof reason === 'string' && reason.length > 0) {
    const exactReasonHint = RECOVERY_HINTS[reason];
    if (exactReasonHint !== undefined) {
      return exactReasonHint;
    }
  }

  // 3. Category-level fallback
  if (typeof category === 'string' && category.length > 0) {
    switch (category) {
      case 'egress':
        return RECOVERY_HINTS['domain_not_allowed']!;
      case 'download':
        return RECOVERY_HINTS['executable_magic']!;
      case 'injection':
        return RECOVERY_HINTS['injection']!;
      case 'path':
        return RECOVERY_HINTS['outside_allow_roots']!;
      case 'project':
        return RECOVERY_HINTS['excluded_project']!;
      case 'secret':
        return RECOVERY_HINTS['secret']!;
      case 'size':
        return RECOVERY_HINTS['max_response_bytes']!;
      case 'tool':
        return RECOVERY_HINTS['tool_not_in_allowlist']!;
      case 'lane':
        return RECOVERY_HINTS['LANE_ISOLATION_DENIED']!;
      case 'taint':
        return RECOVERY_HINTS['TAINT_METADATA_INVALID']!;
      case 'capability':
        return RECOVERY_HINTS['CAP_TOOL_NOT_ALLOWED']!;
      default:
        break;
    }
  }

  return RECOVERY_HINTS['default']!;
}
