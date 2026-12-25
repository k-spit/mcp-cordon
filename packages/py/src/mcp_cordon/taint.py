"""Multi-bot `untrusted_origin` taint-propagation tagging with monotonic provenance
preservation, tamper-evident canonical SHA-256 digests, and fail-closed verification.

Strictly zero runtime dependencies.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Generic, Literal, Mapping, Sequence, TypeVar

from .audit import encode_canonical_json_string
from .policy import MCP_CORDON_BLOCKED_CODE
from .untrusted import (
    UNTRUSTED_ENVELOPE_HEADER,
    UntrustedContentEnvelope,
    has_invisible_characters,
)

T = TypeVar("T")

TAINT_SCHEMA_VERSION: Literal[1] = 1
UNTRUSTED_ORIGIN_TAG: Literal["untrusted_origin"] = "untrusted_origin"

DEFAULT_MAX_TAINT_DEPTH = 32
DEFAULT_MAX_TAINT_HOPS = 64
DEFAULT_MAX_TAINT_ORIGINS = 64
DEFAULT_MAX_TAINT_TAGS = 64
DEFAULT_MAX_TAINT_FIELD_LENGTH = 512
DEFAULT_MAX_TAG_LENGTH = 64
DEFAULT_MAX_NONCE_LENGTH = 128

TaintTrustTier = Literal["trusted", "internal", "untrusted"]

TaintOriginKind = Literal[
    "web",
    "pdf",
    "code",
    "ocr",
    "email",
    "mcp_tool",
    "file",
    "api",
    "database",
    "agent",
    "system",
    "user",
    "other",
]

TaintDenyCode = Literal[
    "TAINT_METADATA_MISSING",
    "TAINT_METADATA_INVALID",
    "TAINT_ORIGIN_DOWNGRADE_DENIED",
    "TAINT_TRUST_FORGERY_DENIED",
    "TAINT_DIGEST_MISMATCH",
    "TAINT_SPOOF_DETECTED",
    "TAINT_HOP_CHAIN_INVALID",
    "TAINT_LIMIT_EXCEEDED",
]

_HEX64_LOWER_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_ISO_8601_TIMESTAMP_RE = re.compile(
    r"\A\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])"
    r"T(?:[01]\d|2[0-3]):[0-5]\d:(?:[0-5]\d|60)(?:\.\d{1,9})?"
    r"(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)\Z"
)
_VALID_TAINT_TAG_RE = re.compile(r"\A[a-z][a-z0-9_.:-]{0,63}\Z")
_UNTRUSTED_DATA_TAG_RE = re.compile(
    r"<\s*/?\s*untrusted_data(?=[\s/>\x00-\x1f\x7f]|\Z)", re.IGNORECASE
)

_VALID_TRUST_TIERS: frozenset[str] = frozenset({"trusted", "internal", "untrusted"})
_VALID_ORIGIN_KINDS: frozenset[str] = frozenset(
    {
        "web",
        "pdf",
        "code",
        "ocr",
        "email",
        "mcp_tool",
        "file",
        "api",
        "database",
        "agent",
        "system",
        "user",
        "other",
    }
)

_EXPECTED_TAINT_KEYS: frozenset[str] = frozenset(
    {
        "schemaVersion",
        "trustTier",
        "untrustedOrigin",
        "tags",
        "origins",
        "hops",
        "payloadDigest",
        "digest",
    }
)
_EXPECTED_ORIGIN_KEYS: frozenset[str] = frozenset(
    {"source", "channel", "trustTier", "retrievedAt", "nonce", "digest"}
)
_EXPECTED_HOP_KEYS: frozenset[str] = frozenset(
    {"hop", "actor", "operation", "timestamp", "inputCount", "prevDigest"}
)


@dataclass(frozen=True)
class TaintOriginRecord:
    source: str
    channel: TaintOriginKind
    trust_tier: TaintTrustTier
    retrieved_at: str
    nonce: str | None = None
    digest: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "channel": self.channel,
            "trustTier": self.trust_tier,
            "retrievedAt": self.retrieved_at,
            "nonce": self.nonce,
            "digest": self.digest,
        }


@dataclass(frozen=True)
class TaintHop:
    hop: int
    actor: str
    operation: str
    timestamp: str
    input_count: int
    prev_digest: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "hop": self.hop,
            "actor": self.actor,
            "operation": self.operation,
            "timestamp": self.timestamp,
            "inputCount": self.input_count,
            "prevDigest": self.prev_digest,
        }


@dataclass(frozen=True)
class TaintMetadata:
    schema_version: Literal[1]
    trust_tier: TaintTrustTier
    untrusted_origin: bool
    tags: tuple[str, ...]
    origins: tuple[TaintOriginRecord, ...]
    hops: tuple[TaintHop, ...]
    payload_digest: str | None
    digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schemaVersion": self.schema_version,
            "trustTier": self.trust_tier,
            "untrustedOrigin": self.untrusted_origin,
            "tags": list(self.tags),
            "origins": [o.to_dict() for o in self.origins],
            "hops": [h.to_dict() for h in self.hops],
            "payloadDigest": self.payload_digest,
            "digest": self.digest,
        }


@dataclass(frozen=True)
class TaintedPayload(Generic[T]):
    payload: T
    taint: TaintMetadata

    def to_dict(self) -> dict[str, Any]:
        return {
            "payload": self.payload,
            "taint": self.taint.to_dict(),
        }


@dataclass(frozen=True)
class TaintLimits:
    max_depth: int = DEFAULT_MAX_TAINT_DEPTH
    max_hops: int = DEFAULT_MAX_TAINT_HOPS
    max_origins: int = DEFAULT_MAX_TAINT_ORIGINS
    max_tags: int = DEFAULT_MAX_TAINT_TAGS
    max_field_length: int = DEFAULT_MAX_TAINT_FIELD_LENGTH
    max_tag_length: int = DEFAULT_MAX_TAG_LENGTH
    max_nonce_length: int = DEFAULT_MAX_NONCE_LENGTH


@dataclass(frozen=True)
class TaintVerificationResult:
    valid: bool
    code: TaintDenyCode | None = None
    reason: str | None = None
    trust_tier: TaintTrustTier | None = None
    untrusted_origin: bool | None = None


@dataclass(frozen=True)
class NestedTaintScanResult:
    found_untrusted_envelope: bool
    tainted_nodes: tuple[TaintMetadata, ...]
    max_trust_tier: TaintTrustTier | None
    invalid_node_reason: str | None = None
    limit_exceeded: bool = False


class TaintVerificationError(ValueError):
    """Raised when fail-closed taint metadata or payload verification rejects input."""

    def __init__(self, result: TaintVerificationResult) -> None:
        code: TaintDenyCode = result.code or "TAINT_METADATA_INVALID"
        reason = result.reason or "Blocked by fail-closed taint verification"
        super().__init__(
            f"Blocked by mcp-cordon taint verification ({code}): {reason}"
        )
        self.valid = False
        self.code: TaintDenyCode = code
        self.rpc_code: int = MCP_CORDON_BLOCKED_CODE
        self.reason = reason
        self.result = TaintVerificationResult(
            valid=False,
            code=code,
            reason=reason,
            trust_tier=result.trust_tier,
            untrusted_origin=result.untrusted_origin,
        )


def _now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _trust_rank(tier: TaintTrustTier) -> int:
    if tier == "trusted":
        return 0
    if tier == "internal":
        return 1
    return 2


def _max_trust_tier(a: TaintTrustTier, b: TaintTrustTier) -> TaintTrustTier:
    return a if _trust_rank(a) >= _trust_rank(b) else b


def _resolve_limits(
    limits: TaintLimits | None = None,
    *,
    max_depth: int | None = None,
    max_hops: int | None = None,
    max_origins: int | None = None,
    max_tags: int | None = None,
    max_field_length: int | None = None,
    max_tag_length: int | None = None,
    max_nonce_length: int | None = None,
) -> TaintLimits:
    base = limits if limits is not None else TaintLimits()
    return TaintLimits(
        max_depth=max_depth if max_depth is not None else base.max_depth,
        max_hops=max_hops if max_hops is not None else base.max_hops,
        max_origins=max_origins if max_origins is not None else base.max_origins,
        max_tags=max_tags if max_tags is not None else base.max_tags,
        max_field_length=(
            max_field_length
            if max_field_length is not None
            else base.max_field_length
        ),
        max_tag_length=(
            max_tag_length if max_tag_length is not None else base.max_tag_length
        ),
        max_nonce_length=(
            max_nonce_length
            if max_nonce_length is not None
            else base.max_nonce_length
        ),
    )


def _has_control_char(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            return True
    return False


def _has_spoof_characters(value: str) -> bool:
    if _has_control_char(value) or has_invisible_characters(value):
        return True
    if "<" in value or ">" in value:
        return True
    if UNTRUSTED_ENVELOPE_HEADER in value:
        return True
    return False


def _has_untrusted_envelope_marker(text: str) -> bool:
    if not text:
        return False
    if UNTRUSTED_ENVELOPE_HEADER in text:
        return True
    if "<" in text and _UNTRUSTED_DATA_TAG_RE.search(text) is not None:
        return True
    return False


def _fail(
    code: TaintDenyCode,
    reason: str,
    *,
    trust_tier: TaintTrustTier | None = None,
    untrusted_origin: bool | None = None,
) -> TaintVerificationResult:
    return TaintVerificationResult(
        valid=False,
        code=code,
        reason=reason,
        trust_tier=trust_tier,
        untrusted_origin=untrusted_origin,
    )


def _validate_provenance_string(
    raw: Any, field_name: str, max_length: int
) -> tuple[str | None, TaintVerificationResult | None]:
    if not isinstance(raw, str):
        return None, _fail("TAINT_METADATA_INVALID", f"{field_name} must be a string")
    if len(raw) == 0 or len(raw.strip()) == 0:
        return None, _fail(
            "TAINT_METADATA_INVALID", f"{field_name} must be a non-empty string"
        )
    if len(raw) > max_length:
        return None, _fail(
            "TAINT_LIMIT_EXCEEDED",
            f"{field_name} exceeds maximum length of {max_length}",
        )
    if _has_spoof_characters(raw):
        return None, _fail(
            "TAINT_SPOOF_DETECTED",
            f"{field_name} contains disallowed control, invisible, or delimiter characters",
        )
    return raw, None


def _validate_optional_nonce(
    raw: Any, max_length: int
) -> tuple[str | None, TaintVerificationResult | None]:
    if raw is None:
        return None, None
    return _validate_provenance_string(raw, "nonce", max_length)


def _validate_optional_hex_digest(
    raw: Any, field_name: str
) -> tuple[str | None, TaintVerificationResult | None]:
    if raw is None:
        return None, None
    if not isinstance(raw, str) or _HEX64_LOWER_RE.match(raw) is None:
        return None, _fail(
            "TAINT_METADATA_INVALID",
            f"{field_name} must be a 64-character lowercase hex SHA-256 string or null",
        )
    return raw, None


def _validate_timestamp(
    raw: Any, field_name: str
) -> tuple[str | None, TaintVerificationResult | None]:
    if not isinstance(raw, str) or _ISO_8601_TIMESTAMP_RE.match(raw) is None:
        return None, _fail(
            "TAINT_METADATA_INVALID",
            f"{field_name} must be a valid ISO-8601 timestamp",
        )
    return raw, None


def _validate_tag(
    raw: Any, max_tag_length: int
) -> tuple[str | None, TaintVerificationResult | None]:
    if not isinstance(raw, str):
        return None, _fail("TAINT_METADATA_INVALID", "taint tag must be a string")
    if len(raw) == 0:
        return None, _fail("TAINT_METADATA_INVALID", "taint tag must be non-empty")
    if len(raw) > max_tag_length:
        return None, _fail(
            "TAINT_LIMIT_EXCEEDED",
            f"taint tag exceeds maximum length of {max_tag_length}",
        )
    if _has_spoof_characters(raw):
        return None, _fail(
            "TAINT_SPOOF_DETECTED",
            "taint tag contains disallowed control, invisible, or delimiter characters",
        )
    if _VALID_TAINT_TAG_RE.match(raw) is None:
        return None, _fail(
            "TAINT_METADATA_INVALID",
            f'taint tag "{raw}" must match /^[a-z][a-z0-9_.:-]{{0,63}}$/',
        )
    return raw, None


def _normalize_tags(
    raw_tags: Sequence[str] | None,
    trust_tier: TaintTrustTier,
    limits: TaintLimits,
) -> tuple[str, ...]:
    seen: set[str] = set()
    if raw_tags is not None:
        for raw_tag in raw_tags:
            val, err = _validate_tag(raw_tag, limits.max_tag_length)
            if err is not None:
                raise TaintVerificationError(err)
            assert val is not None
            seen.add(val)
    if trust_tier == "untrusted":
        seen.add(UNTRUSTED_ORIGIN_TAG)
    if UNTRUSTED_ORIGIN_TAG in seen and trust_tier != "untrusted":
        raise TaintVerificationError(
            _fail(
                "TAINT_TRUST_FORGERY_DENIED",
                f'Cannot apply "{UNTRUSTED_ORIGIN_TAG}" tag to non-untrusted tier "{trust_tier}"',
            )
        )
    sorted_tags = tuple(sorted(seen))
    if len(sorted_tags) > limits.max_tags:
        raise TaintVerificationError(
            _fail(
                "TAINT_LIMIT_EXCEEDED",
                f"taint tag count {len(sorted_tags)} exceeds limit of {limits.max_tags}",
            )
        )
    return sorted_tags


def _serialize_canonical_json_value(
    value: Any,
    depth: int,
    max_depth: int,
    seen: set[int],
) -> str:
    if depth > max_depth:
        raise TaintVerificationError(
            _fail(
                "TAINT_LIMIT_EXCEEDED",
                f"payload nesting depth exceeds limit of {max_depth}",
            )
        )
    if isinstance(value, UntrustedContentEnvelope):
        return _serialize_canonical_json_value(
            _envelope_to_plain_dict(value), depth, max_depth, seen
        )
    if isinstance(value, TaintMetadata):
        return _serialize_canonical_json_value(
            value.to_dict(), depth, max_depth, seen
        )
    if isinstance(value, TaintedPayload):
        return _serialize_canonical_json_value(
            value.to_dict(), depth, max_depth, seen
        )
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise TaintVerificationError(
                _fail("TAINT_METADATA_INVALID", "payload contains non-finite number")
            )
        if value == 0.0:
            return "0"
        if value.is_integer() and abs(value) < 1e21:
            return str(int(value))
        return repr(value)
    if isinstance(value, str):
        return encode_canonical_json_string(value)
    if isinstance(value, (list, tuple)):
        obj_id = id(value)
        if obj_id in seen:
            raise TaintVerificationError(
                _fail("TAINT_LIMIT_EXCEEDED", "payload contains circular reference")
            )
        seen.add(obj_id)
        try:
            items = [
                _serialize_canonical_json_value(item, depth + 1, max_depth, seen)
                for item in value
            ]
        finally:
            seen.remove(obj_id)
        return "[" + ",".join(items) + "]"
    if isinstance(value, Mapping):
        obj_id = id(value)
        if obj_id in seen:
            raise TaintVerificationError(
                _fail("TAINT_LIMIT_EXCEEDED", "payload contains circular reference")
            )
        seen.add(obj_id)
        try:
            keys = sorted(str(k) for k in value.keys())
            entries = [
                f"{encode_canonical_json_string(k)}:"
                f"{_serialize_canonical_json_value(value[k], depth + 1, max_depth, seen)}"
                for k in keys
            ]
        finally:
            seen.remove(obj_id)
        return "{" + ",".join(entries) + "}"
    raise TaintVerificationError(
        _fail("TAINT_METADATA_INVALID", f"unsupported payload type: {type(value).__name__}")
    )


def _envelope_to_plain_dict(env: UntrustedContentEnvelope) -> dict[str, Any]:
    out: dict[str, Any] = {
        "trust": env.trust,
        "instructionsAllowed": env.instructions_allowed,
        "sourceKind": env.source_kind,
        "origin": env.origin,
        "retrievedAt": env.retrieved_at,
        "boundaryTag": env.boundary_tag,
        "sanitizedContent": env.sanitized_content,
        "framedText": env.framed_text,
        "delimitersEscaped": env.delimiters_escaped,
        "invisibleCharsStripped": env.invisible_chars_stripped,
        "injectionScan": {
            "flagged": env.injection_scan.flagged,
            "riskLevel": env.injection_scan.risk_level,
            "matches": [
                {
                    "ruleId": m.rule_id,
                    "category": m.category,
                    "severity": m.severity,
                    "start": m.start,
                    "end": m.end,
                }
                for m in env.injection_scan.matches
            ],
        },
    }
    if env.content_type is not None:
        out["contentType"] = env.content_type
    if env.metadata is not None:
        out["metadata"] = dict(env.metadata)
    return out


def compute_payload_digest(
    payload: Any, *, max_depth: int = DEFAULT_MAX_TAINT_DEPTH
) -> str:
    """Compute a deterministic 64-hex lowercase SHA-256 digest over a JSON-serializable payload."""
    canonical = _serialize_canonical_json_value(payload, 0, max_depth, set())
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _serialize_origin_canonical(origin: TaintOriginRecord) -> str:
    digest_json = (
        "null" if origin.digest is None else encode_canonical_json_string(origin.digest)
    )
    nonce_json = (
        "null" if origin.nonce is None else encode_canonical_json_string(origin.nonce)
    )
    return (
        "{"
        f'"channel":{encode_canonical_json_string(origin.channel)},'
        f'"digest":{digest_json},'
        f'"nonce":{nonce_json},'
        f'"retrievedAt":{encode_canonical_json_string(origin.retrieved_at)},'
        f'"source":{encode_canonical_json_string(origin.source)},'
        f'"trustTier":{encode_canonical_json_string(origin.trust_tier)}'
        "}"
    )


def _serialize_hop_canonical(hop: TaintHop) -> str:
    prev_json = (
        "null"
        if hop.prev_digest is None
        else encode_canonical_json_string(hop.prev_digest)
    )
    return (
        "{"
        f'"actor":{encode_canonical_json_string(hop.actor)},'
        f'"hop":{hop.hop},'
        f'"inputCount":{hop.input_count},'
        f'"operation":{encode_canonical_json_string(hop.operation)},'
        f'"prevDigest":{prev_json},'
        f'"timestamp":{encode_canonical_json_string(hop.timestamp)}'
        "}"
    )


def _hop_identity_key(hop: TaintHop) -> str:
    prev_json = (
        "null"
        if hop.prev_digest is None
        else encode_canonical_json_string(hop.prev_digest)
    )
    return (
        f"{encode_canonical_json_string(hop.timestamp)}|"
        f"{encode_canonical_json_string(hop.actor)}|"
        f"{encode_canonical_json_string(hop.operation)}|"
        f"{hop.input_count}|{prev_json}"
    )


def compute_taint_digest(
    metadata: TaintMetadata | Mapping[str, Any],
) -> str:
    """Compute the canonical 64-hex lowercase SHA-256 digest of a TaintMetadata record."""
    if isinstance(metadata, TaintMetadata):
        schema_version = metadata.schema_version
        trust_tier = metadata.trust_tier
        untrusted_origin = metadata.untrusted_origin
        tags = metadata.tags
        origins = metadata.origins
        hops = metadata.hops
        payload_digest = metadata.payload_digest
    elif isinstance(metadata, Mapping):
        schema_version = metadata.get("schemaVersion", metadata.get("schema_version"))  # type: ignore[assignment]
        trust_tier = metadata.get("trustTier", metadata.get("trust_tier"))  # type: ignore[assignment]
        untrusted_origin = metadata.get(
            "untrustedOrigin", metadata.get("untrusted_origin")
        )  # type: ignore[assignment]
        tags = tuple(metadata["tags"])
        origins = tuple(
            o
            if isinstance(o, TaintOriginRecord)
            else TaintOriginRecord(
                source=o["source"],
                channel=o["channel"],
                trust_tier=o.get("trustTier", o.get("trust_tier")),
                retrieved_at=o.get("retrievedAt", o.get("retrieved_at")),
                nonce=o.get("nonce"),
                digest=o.get("digest"),
            )
            for o in metadata["origins"]
        )
        hops = tuple(
            h
            if isinstance(h, TaintHop)
            else TaintHop(
                hop=h["hop"],
                actor=h["actor"],
                operation=h["operation"],
                timestamp=h["timestamp"],
                input_count=h.get("inputCount", h.get("input_count")),
                prev_digest=h.get("prevDigest", h.get("prev_digest")),
            )
            for h in metadata["hops"]
        )
        payload_digest = metadata.get("payloadDigest", metadata.get("payload_digest"))
    else:
        raise TaintVerificationError(
            _fail("TAINT_METADATA_INVALID", "metadata must be a TaintMetadata or mapping")
        )

    tags_json = "[" + ",".join(encode_canonical_json_string(t) for t in tags) + "]"
    origins_json = "[" + ",".join(_serialize_origin_canonical(o) for o in origins) + "]"
    hops_json = "[" + ",".join(_serialize_hop_canonical(h) for h in hops) + "]"
    payload_digest_json = (
        "null"
        if payload_digest is None
        else encode_canonical_json_string(payload_digest)
    )
    untrusted_json = "true" if untrusted_origin else "false"
    canonical = (
        "{"
        f'"hops":{hops_json},'
        f'"origins":{origins_json},'
        f'"payloadDigest":{payload_digest_json},'
        f'"schemaVersion":{schema_version},'
        f'"tags":{tags_json},'
        f'"trustTier":{encode_canonical_json_string(trust_tier)},'
        f'"untrustedOrigin":{untrusted_json}'
        "}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _build_final_metadata(
    *,
    trust_tier: TaintTrustTier,
    untrusted_origin: bool,
    tags: tuple[str, ...],
    origins: tuple[TaintOriginRecord, ...],
    hops: tuple[TaintHop, ...],
    payload_digest: str | None,
) -> TaintMetadata:
    digest = compute_taint_digest(
        TaintMetadata(
            schema_version=TAINT_SCHEMA_VERSION,
            trust_tier=trust_tier,
            untrusted_origin=untrusted_origin,
            tags=tags,
            origins=origins,
            hops=hops,
            payload_digest=payload_digest,
            digest="",
        )
    )
    return TaintMetadata(
        schema_version=TAINT_SCHEMA_VERSION,
        trust_tier=trust_tier,
        untrusted_origin=untrusted_origin,
        tags=tags,
        origins=origins,
        hops=hops,
        payload_digest=payload_digest,
        digest=digest,
    )


def _deduplicate_and_sort_origins(
    origins: Sequence[TaintOriginRecord], max_origins: int
) -> tuple[TaintOriginRecord, ...]:
    seen: dict[str, TaintOriginRecord] = {}
    for origin in origins:
        key = _serialize_origin_canonical(origin)
        if key not in seen:
            seen[key] = origin
    sorted_origins = tuple(seen[k] for k in sorted(seen.keys()))
    if len(sorted_origins) > max_origins:
        raise TaintVerificationError(
            _fail(
                "TAINT_LIMIT_EXCEEDED",
                f"origin provenance count {len(sorted_origins)} exceeds limit of {max_origins}",
            )
        )
    return sorted_origins


def _is_exact_taint_metadata_shape(value: Mapping[str, Any]) -> bool:
    return (
        "schemaVersion" in value
        and "trustTier" in value
        and "untrustedOrigin" in value
        and "tags" in value
        and "origins" in value
        and "hops" in value
        and "digest" in value
    )


def _has_untrusted_taint_hint(value: Mapping[str, Any]) -> bool:
    if value.get("untrustedOrigin") is True or value.get("untrusted_origin") is True:
        return True
    if value.get("trustTier") == "untrusted" or value.get("trust_tier") == "untrusted":
        return True
    if value.get("trust") == "untrusted":
        return True
    tags = value.get("tags")
    if isinstance(tags, (list, tuple)) and UNTRUSTED_ORIGIN_TAG in tags:
        return True
    return False


def _coerce_verified_metadata(
    raw: TaintMetadata | Mapping[str, Any], limits: TaintLimits
) -> tuple[TaintMetadata | None, TaintVerificationResult]:
    if isinstance(raw, TaintMetadata):
        as_dict: Any = raw.to_dict()
    else:
        as_dict = raw
    result = verify_taint_metadata(as_dict, limits=limits)
    if not result.valid:
        return None, result
    if isinstance(raw, TaintMetadata):
        return raw, result
    origins = tuple(
        TaintOriginRecord(
            source=o["source"],
            channel=o["channel"],
            trust_tier=o["trustTier"],
            retrieved_at=o["retrievedAt"],
            nonce=o["nonce"],
            digest=o["digest"],
        )
        for o in as_dict["origins"]
    )
    hops = tuple(
        TaintHop(
            hop=h["hop"],
            actor=h["actor"],
            operation=h["operation"],
            timestamp=h["timestamp"],
            input_count=h["inputCount"],
            prev_digest=h["prevDigest"],
        )
        for h in as_dict["hops"]
    )
    return (
        TaintMetadata(
            schema_version=TAINT_SCHEMA_VERSION,
            trust_tier=as_dict["trustTier"],
            untrusted_origin=as_dict["untrustedOrigin"],
            tags=tuple(as_dict["tags"]),
            origins=origins,
            hops=hops,
            payload_digest=as_dict["payloadDigest"],
            digest=as_dict["digest"],
        ),
        result,
    )


def scan_nested_taint(
    value: Any,
    *,
    limits: TaintLimits | None = None,
    max_depth: int | None = None,
) -> NestedTaintScanResult:
    """Recursively scan a payload value (bounded depth, cycle-safe) for nested tainted
    objects or untrusted envelope markers.
    """
    resolved = _resolve_limits(limits, max_depth=max_depth)
    tainted_nodes: list[TaintMetadata] = []
    seen_digest: set[str] = set()
    visiting: set[int] = set()
    found_untrusted_envelope = False
    max_tier: TaintTrustTier | None = None
    invalid_node_reason: str | None = None
    limit_exceeded = False

    def visit(node: Any, depth: int) -> None:
        nonlocal found_untrusted_envelope, max_tier, invalid_node_reason, limit_exceeded
        if limit_exceeded or invalid_node_reason is not None:
            return
        if depth > resolved.max_depth:
            limit_exceeded = True
            invalid_node_reason = (
                f"payload nesting depth exceeds limit of {resolved.max_depth}"
            )
            return
        if isinstance(node, str):
            if _has_untrusted_envelope_marker(node):
                found_untrusted_envelope = True
                max_tier = (
                    _max_trust_tier(max_tier, "untrusted")
                    if max_tier is not None
                    else "untrusted"
                )
            return
        if isinstance(node, UntrustedContentEnvelope):
            found_untrusted_envelope = True
            max_tier = (
                _max_trust_tier(max_tier, "untrusted")
                if max_tier is not None
                else "untrusted"
            )
            return
        if isinstance(node, TaintedPayload):
            verified, res = _coerce_verified_metadata(node.taint, resolved)
            if verified is None:
                invalid_node_reason = (
                    f"nested taint metadata invalid ({res.code}): {res.reason}"
                )
                return
            if verified.digest not in seen_digest:
                seen_digest.add(verified.digest)
                tainted_nodes.append(verified)
            max_tier = (
                _max_trust_tier(max_tier, verified.trust_tier)
                if max_tier is not None
                else verified.trust_tier
            )
            visit(node.payload, depth + 1)
            return
        if isinstance(node, TaintMetadata):
            verified, res = _coerce_verified_metadata(node, resolved)
            if verified is None:
                invalid_node_reason = (
                    f"nested taint metadata invalid ({res.code}): {res.reason}"
                )
                return
            if verified.digest not in seen_digest:
                seen_digest.add(verified.digest)
                tainted_nodes.append(verified)
            max_tier = (
                _max_trust_tier(max_tier, verified.trust_tier)
                if max_tier is not None
                else verified.trust_tier
            )
            return
        if isinstance(node, (list, tuple)):
            obj_id = id(node)
            if obj_id in visiting:
                limit_exceeded = True
                invalid_node_reason = "payload contains circular reference"
                return
            visiting.add(obj_id)
            try:
                for item in node:
                    visit(item, depth + 1)
            finally:
                visiting.remove(obj_id)
            return
        if isinstance(node, Mapping):
            obj_id = id(node)
            if obj_id in visiting:
                limit_exceeded = True
                invalid_node_reason = "payload contains circular reference"
                return
            visiting.add(obj_id)
            try:
                skip_taint_key = False
                raw_taint = node.get("taint")
                if isinstance(raw_taint, TaintMetadata) or (
                    isinstance(raw_taint, Mapping)
                    and _is_exact_taint_metadata_shape(raw_taint)
                ):
                    verified, res = _coerce_verified_metadata(raw_taint, resolved)
                    if verified is None:
                        invalid_node_reason = (
                            f"nested taint metadata invalid ({res.code}): {res.reason}"
                        )
                        return
                    if verified.digest not in seen_digest:
                        seen_digest.add(verified.digest)
                        tainted_nodes.append(verified)
                    max_tier = (
                        _max_trust_tier(max_tier, verified.trust_tier)
                        if max_tier is not None
                        else verified.trust_tier
                    )
                    skip_taint_key = True
                elif _is_exact_taint_metadata_shape(node):
                    verified, res = _coerce_verified_metadata(node, resolved)
                    if verified is None:
                        invalid_node_reason = (
                            f"nested taint metadata invalid ({res.code}): {res.reason}"
                        )
                        return
                    if verified.digest not in seen_digest:
                        seen_digest.add(verified.digest)
                        tainted_nodes.append(verified)
                    max_tier = (
                        _max_trust_tier(max_tier, verified.trust_tier)
                        if max_tier is not None
                        else verified.trust_tier
                    )
                    return
                elif _has_untrusted_taint_hint(node):
                    found_untrusted_envelope = True
                    max_tier = (
                        _max_trust_tier(max_tier, "untrusted")
                        if max_tier is not None
                        else "untrusted"
                    )
                for key, val in node.items():
                    if skip_taint_key and key == "taint":
                        continue
                    visit(val, depth + 1)
            finally:
                visiting.remove(obj_id)

    visit(value, 0)

    return NestedTaintScanResult(
        found_untrusted_envelope=found_untrusted_envelope,
        tainted_nodes=tuple(tainted_nodes),
        max_trust_tier=max_tier,
        invalid_node_reason=invalid_node_reason,
        limit_exceeded=limit_exceeded,
    )


def tag_untrusted_origin(
    payload: T,
    *,
    source: str,
    channel: TaintOriginKind,
    actor: str | None = None,
    operation: str | None = None,
    tags: Sequence[str] | None = None,
    retrieved_at: str | None = None,
    nonce: str | None = None,
    origin_digest: str | None = None,
    bind_payload_digest: bool = False,
    limits: TaintLimits | None = None,
) -> TaintedPayload[T]:
    """Tag an external, scraped, or tool-returned payload with explicit `untrusted_origin` provenance."""
    resolved = _resolve_limits(limits)
    safe_source, err = _validate_provenance_string(
        source, "source", resolved.max_field_length
    )
    if err is not None:
        raise TaintVerificationError(err)
    assert safe_source is not None

    if channel not in _VALID_ORIGIN_KINDS:
        raise TaintVerificationError(
            _fail("TAINT_METADATA_INVALID", f'invalid origin channel "{channel}"')
        )

    safe_ts, err = _validate_timestamp(
        retrieved_at if retrieved_at is not None else _now_iso(), "retrievedAt"
    )
    if err is not None:
        raise TaintVerificationError(err)
    assert safe_ts is not None

    safe_actor, err = _validate_provenance_string(
        actor if actor is not None else f"ingest:{channel}",
        "actor",
        resolved.max_field_length,
    )
    if err is not None:
        raise TaintVerificationError(err)
    assert safe_actor is not None

    safe_op, err = _validate_provenance_string(
        operation if operation is not None else "ingest",
        "operation",
        resolved.max_field_length,
    )
    if err is not None:
        raise TaintVerificationError(err)
    assert safe_op is not None

    safe_nonce, err = _validate_optional_nonce(nonce, resolved.max_nonce_length)
    if err is not None:
        raise TaintVerificationError(err)

    safe_origin_digest, err = _validate_optional_hex_digest(
        origin_digest, "originDigest"
    )
    if err is not None:
        raise TaintVerificationError(err)

    norm_tags = _normalize_tags(tags, "untrusted", resolved)
    payload_digest = (
        compute_payload_digest(payload, max_depth=resolved.max_depth)
        if bind_payload_digest
        else None
    )

    origin = TaintOriginRecord(
        source=safe_source,
        channel=channel,
        trust_tier="untrusted",
        retrieved_at=safe_ts,
        nonce=safe_nonce,
        digest=safe_origin_digest if safe_origin_digest is not None else payload_digest,
    )
    hop = TaintHop(
        hop=1,
        actor=safe_actor,
        operation=safe_op,
        timestamp=safe_ts,
        input_count=1,
        prev_digest=None,
    )
    taint = _build_final_metadata(
        trust_tier="untrusted",
        untrusted_origin=True,
        tags=norm_tags,
        origins=(origin,),
        hops=(hop,),
        payload_digest=payload_digest,
    )
    return TaintedPayload(payload=payload, taint=taint)


def tag_untrusted_envelope(
    envelope: UntrustedContentEnvelope,
    *,
    actor: str | None = None,
    operation: str | None = None,
    tags: Sequence[str] | None = None,
    nonce: str | None = None,
    bind_payload_digest: bool = False,
    limits: TaintLimits | None = None,
) -> TaintedPayload[UntrustedContentEnvelope]:
    """Wrap an existing UntrustedContentEnvelope into a TaintedPayload preserving provenance."""
    return tag_untrusted_origin(
        envelope,
        source=envelope.origin,
        channel=envelope.source_kind,
        retrieved_at=envelope.retrieved_at,
        actor=actor if actor is not None else f"envelope:{envelope.source_kind}",
        operation=operation if operation is not None else "wrap",
        tags=tags,
        nonce=nonce,
        bind_payload_digest=bind_payload_digest,
        limits=limits,
    )


def tag_trusted_payload(
    payload: T,
    *,
    source: str,
    channel: Literal["system", "user", "agent"] = "system",
    actor: str | None = None,
    operation: str | None = None,
    tags: Sequence[str] | None = None,
    retrieved_at: str | None = None,
    nonce: str | None = None,
    trust_tier: Literal["trusted", "internal"] = "trusted",
    bind_payload_digest: bool = False,
    limits: TaintLimits | None = None,
) -> TaintedPayload[T]:
    """Tag a verified trusted or internal payload. Fails closed if payload contains untrusted markers."""
    resolved = _resolve_limits(limits)
    if trust_tier not in ("trusted", "internal"):
        raise TaintVerificationError(
            _fail(
                "TAINT_TRUST_FORGERY_DENIED",
                'tag_trusted_payload only permits trust_tier "trusted" or "internal"',
            )
        )

    safe_source, err = _validate_provenance_string(
        source, "source", resolved.max_field_length
    )
    if err is not None:
        raise TaintVerificationError(err)
    assert safe_source is not None

    if channel not in ("system", "user", "agent"):
        raise TaintVerificationError(
            _fail(
                "TAINT_METADATA_INVALID",
                f'invalid trusted origin channel "{channel}"',
            )
        )

    safe_ts, err = _validate_timestamp(
        retrieved_at if retrieved_at is not None else _now_iso(), "retrievedAt"
    )
    if err is not None:
        raise TaintVerificationError(err)
    assert safe_ts is not None

    safe_actor, err = _validate_provenance_string(
        actor if actor is not None else f"trusted:{channel}",
        "actor",
        resolved.max_field_length,
    )
    if err is not None:
        raise TaintVerificationError(err)
    assert safe_actor is not None

    safe_op, err = _validate_provenance_string(
        operation if operation is not None else "originate",
        "operation",
        resolved.max_field_length,
    )
    if err is not None:
        raise TaintVerificationError(err)
    assert safe_op is not None

    safe_nonce, err = _validate_optional_nonce(nonce, resolved.max_nonce_length)
    if err is not None:
        raise TaintVerificationError(err)

    scan = scan_nested_taint(payload, limits=resolved)
    if scan.limit_exceeded:
        raise TaintVerificationError(
            _fail(
                "TAINT_LIMIT_EXCEEDED",
                scan.invalid_node_reason or "payload limit exceeded",
            )
        )
    if scan.invalid_node_reason is not None:
        raise TaintVerificationError(
            _fail("TAINT_METADATA_INVALID", scan.invalid_node_reason)
        )
    if scan.found_untrusted_envelope or (
        scan.max_trust_tier is not None
        and _trust_rank(scan.max_trust_tier) > _trust_rank(trust_tier)
    ):
        raise TaintVerificationError(
            _fail(
                "TAINT_TRUST_FORGERY_DENIED",
                f'Cannot tag payload as "{trust_tier}" because it contains '
                "untrusted markers or lower-trust tainted content",
            )
        )

    norm_tags = _normalize_tags(tags, trust_tier, resolved)
    payload_digest = (
        compute_payload_digest(payload, max_depth=resolved.max_depth)
        if bind_payload_digest
        else None
    )

    origin = TaintOriginRecord(
        source=safe_source,
        channel=channel,
        trust_tier=trust_tier,
        retrieved_at=safe_ts,
        nonce=safe_nonce,
        digest=payload_digest,
    )
    hop = TaintHop(
        hop=1,
        actor=safe_actor,
        operation=safe_op,
        timestamp=safe_ts,
        input_count=1,
        prev_digest=None,
    )
    taint = _build_final_metadata(
        trust_tier=trust_tier,
        untrusted_origin=False,
        tags=norm_tags,
        origins=(origin,),
        hops=(hop,),
        payload_digest=payload_digest,
    )
    return TaintedPayload(payload=payload, taint=taint)


def _unwrap_taint_input(
    item: TaintMetadata | TaintedPayload[Any] | Mapping[str, Any],
    limits: TaintLimits,
) -> TaintMetadata:
    if isinstance(item, TaintedPayload):
        res = verify_tainted_payload(item, limits=limits)
        if not res.valid:
            raise TaintVerificationError(res)
        return item.taint
    if isinstance(item, Mapping) and "taint" in item and "payload" in item:
        res = verify_tainted_payload(item, limits=limits)
        if not res.valid:
            raise TaintVerificationError(res)
        verified, _ = _coerce_verified_metadata(item["taint"], limits)
        assert verified is not None
        return verified
    verified, res = _coerce_verified_metadata(item, limits)
    if verified is None:
        raise TaintVerificationError(res)
    return verified


def _compute_parent_prev_digest(inputs: Sequence[TaintMetadata]) -> str:
    if len(inputs) == 1:
        return inputs[0].digest
    sorted_digests = sorted(item.digest for item in inputs)
    canonical = (
        "[" + ",".join(encode_canonical_json_string(d) for d in sorted_digests) + "]"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def merge_taint_metadata(
    inputs: Sequence[TaintMetadata | TaintedPayload[Any] | Mapping[str, Any]],
    *,
    actor: str,
    operation: str | None = None,
    timestamp: str | None = None,
    extra_tags: Sequence[str] | None = None,
    payload_digest: str | None = None,
    limits: TaintLimits | None = None,
) -> TaintMetadata:
    """Monotonically merge one or more verified TaintMetadata records (commutative lattice join)."""
    resolved = _resolve_limits(limits)
    if not inputs:
        raise TaintVerificationError(
            _fail(
                "TAINT_METADATA_MISSING",
                "merge_taint_metadata requires at least one input",
            )
        )

    safe_actor, err = _validate_provenance_string(
        actor, "actor", resolved.max_field_length
    )
    if err is not None:
        raise TaintVerificationError(err)
    assert safe_actor is not None

    default_op = "merge" if len(inputs) > 1 else "transform"
    safe_op, err = _validate_provenance_string(
        operation if operation is not None else default_op,
        "operation",
        resolved.max_field_length,
    )
    if err is not None:
        raise TaintVerificationError(err)
    assert safe_op is not None

    safe_ts, err = _validate_timestamp(
        timestamp if timestamp is not None else _now_iso(), "timestamp"
    )
    if err is not None:
        raise TaintVerificationError(err)
    assert safe_ts is not None

    safe_payload_digest, err = _validate_optional_hex_digest(
        payload_digest, "payloadDigest"
    )
    if err is not None:
        raise TaintVerificationError(err)

    verified_inputs = [_unwrap_taint_input(item, resolved) for item in inputs]

    joined_tier: TaintTrustTier = "trusted"
    untrusted = False
    tag_set: set[str] = set()
    all_origins: list[TaintOriginRecord] = []
    hop_map: dict[str, TaintHop] = {}

    for meta in verified_inputs:
        joined_tier = _max_trust_tier(joined_tier, meta.trust_tier)
        if meta.untrusted_origin:
            untrusted = True
        tag_set.update(meta.tags)
        all_origins.extend(meta.origins)
        for hop in meta.hops:
            key = _hop_identity_key(hop)
            if key not in hop_map:
                hop_map[key] = hop

    if extra_tags is not None:
        for raw_tag in extra_tags:
            val, err = _validate_tag(raw_tag, resolved.max_tag_length)
            if err is not None:
                raise TaintVerificationError(err)
            assert val is not None
            if val == UNTRUSTED_ORIGIN_TAG:
                joined_tier = "untrusted"
                untrusted = True
            tag_set.add(val)

    if untrusted or joined_tier == "untrusted":
        joined_tier = "untrusted"
        untrusted = True
        tag_set.add(UNTRUSTED_ORIGIN_TAG)

    tags = tuple(sorted(tag_set))
    if len(tags) > resolved.max_tags:
        raise TaintVerificationError(
            _fail(
                "TAINT_LIMIT_EXCEEDED",
                f"merged taint tag count {len(tags)} exceeds limit of {resolved.max_tags}",
            )
        )

    origins = _deduplicate_and_sort_origins(all_origins, resolved.max_origins)

    ancestor_hops: list[TaintHop] = []
    for idx, key in enumerate(sorted(hop_map.keys())):
        hop = hop_map[key]
        ancestor_hops.append(
            TaintHop(
                hop=idx + 1,
                actor=hop.actor,
                operation=hop.operation,
                timestamp=hop.timestamp,
                input_count=hop.input_count,
                prev_digest=hop.prev_digest,
            )
        )

    prev_digest = _compute_parent_prev_digest(verified_inputs)
    new_hop = TaintHop(
        hop=len(ancestor_hops) + 1,
        actor=safe_actor,
        operation=safe_op,
        timestamp=safe_ts,
        input_count=len(verified_inputs),
        prev_digest=prev_digest,
    )
    hops = (*ancestor_hops, new_hop)
    if len(hops) > resolved.max_hops:
        raise TaintVerificationError(
            _fail(
                "TAINT_LIMIT_EXCEEDED",
                f"hop chain length {len(hops)} exceeds limit of {resolved.max_hops}",
            )
        )

    return _build_final_metadata(
        trust_tier=joined_tier,
        untrusted_origin=untrusted,
        tags=tags,
        origins=origins,
        hops=hops,
        payload_digest=safe_payload_digest,
    )


def propagate_taint(
    inputs: Sequence[TaintMetadata | TaintedPayload[Any] | Mapping[str, Any]],
    next_payload: T,
    *,
    actor: str,
    operation: str | None = None,
    timestamp: str | None = None,
    extra_tags: Sequence[str] | None = None,
    bind_payload_digest: bool = False,
    scan_payload: bool = True,
    limits: TaintLimits | None = None,
) -> TaintedPayload[T]:
    """Propagate taint monotonically from inputs onto a transformed or summarized payload."""
    resolved = _resolve_limits(limits)
    collected: list[TaintMetadata | TaintedPayload[Any] | Mapping[str, Any]] = list(
        inputs
    )
    merged_extra_tags: list[str] = list(extra_tags) if extra_tags is not None else []

    if scan_payload:
        scan = scan_nested_taint(next_payload, limits=resolved)
        if scan.limit_exceeded:
            raise TaintVerificationError(
                _fail(
                    "TAINT_LIMIT_EXCEEDED",
                    scan.invalid_node_reason or "payload limit exceeded",
                )
            )
        if scan.invalid_node_reason is not None:
            raise TaintVerificationError(
                _fail("TAINT_METADATA_INVALID", scan.invalid_node_reason)
            )
        collected.extend(scan.tainted_nodes)
        already_untrusted = any(
            (isinstance(c, TaintedPayload) and c.taint.untrusted_origin)
            or (isinstance(c, TaintMetadata) and c.untrusted_origin)
            or (
                isinstance(c, Mapping)
                and (
                    c.get("untrustedOrigin") is True
                    or (
                        isinstance(c.get("taint"), Mapping)
                        and c["taint"].get("untrustedOrigin") is True
                    )
                )
            )
            for c in collected
        )
        if scan.found_untrusted_envelope and not already_untrusted:
            ts = timestamp if timestamp is not None else _now_iso()
            synthetic = tag_untrusted_origin(
                None,
                source=f"embedded:{actor}",
                channel="other",
                actor=actor,
                operation="detect_embedded_untrusted",
                retrieved_at=ts,
                limits=resolved,
            ).taint
            collected.append(synthetic)
            if UNTRUSTED_ORIGIN_TAG not in merged_extra_tags:
                merged_extra_tags.append(UNTRUSTED_ORIGIN_TAG)

    payload_digest = (
        compute_payload_digest(next_payload, max_depth=resolved.max_depth)
        if bind_payload_digest
        else None
    )

    taint = merge_taint_metadata(
        collected,
        actor=actor,
        operation=operation,
        timestamp=timestamp,
        extra_tags=merged_extra_tags,
        payload_digest=payload_digest,
        limits=resolved,
    )
    return TaintedPayload(payload=next_payload, taint=taint)


def handoff_tainted_payload(
    tainted: TaintedPayload[T] | Mapping[str, Any],
    *,
    actor: str,
    operation: str = "handoff",
    timestamp: str | None = None,
    extra_tags: Sequence[str] | None = None,
    bind_payload_digest: bool | None = None,
    allow_untrusted: bool = True,
    require_payload_digest: bool = False,
    limits: TaintLimits | None = None,
) -> TaintedPayload[T]:
    """Perform a fail-closed inter-agent / cross-bot handoff transition."""
    resolved = _resolve_limits(limits)
    check = verify_tainted_payload(
        tainted,
        allow_untrusted=allow_untrusted,
        require_payload_digest=require_payload_digest,
        limits=resolved,
    )
    if not check.valid:
        raise TaintVerificationError(check)

    if isinstance(tainted, TaintedPayload):
        payload: Any = tainted.payload
        src_taint = tainted.taint
    else:
        payload = tainted["payload"]
        src_taint, _ = _coerce_verified_metadata(tainted["taint"], resolved)
        assert src_taint is not None

    should_bind = (
        bind_payload_digest
        if bind_payload_digest is not None
        else src_taint.payload_digest is not None
    )
    payload_digest = (
        compute_payload_digest(payload, max_depth=resolved.max_depth)
        if should_bind
        else None
    )
    next_taint = merge_taint_metadata(
        [src_taint],
        actor=actor,
        operation=operation,
        timestamp=timestamp,
        extra_tags=extra_tags,
        payload_digest=payload_digest,
        limits=resolved,
    )
    return TaintedPayload(payload=payload, taint=next_taint)


def _verify_origin_record(
    raw: Any, limits: TaintLimits
) -> tuple[TaintOriginRecord | None, TaintVerificationResult | None]:
    if not isinstance(raw, Mapping):
        return None, _fail("TAINT_METADATA_INVALID", "origin record must be an object")
    for key in raw.keys():
        if key not in _EXPECTED_ORIGIN_KEYS:
            return None, _fail(
                "TAINT_METADATA_INVALID", f'unexpected origin field "{key}"'
            )
    source, err = _validate_provenance_string(
        raw.get("source"), "origin.source", limits.max_field_length
    )
    if err is not None:
        return None, err
    assert source is not None

    channel = raw.get("channel")
    if not isinstance(channel, str) or channel not in _VALID_ORIGIN_KINDS:
        return None, _fail("TAINT_METADATA_INVALID", "invalid origin.channel")
    trust_tier = raw.get("trustTier")
    if not isinstance(trust_tier, str) or trust_tier not in _VALID_TRUST_TIERS:
        return None, _fail("TAINT_METADATA_INVALID", "invalid origin.trustTier")

    retrieved_at, err = _validate_timestamp(
        raw.get("retrievedAt"), "origin.retrievedAt"
    )
    if err is not None:
        return None, err
    assert retrieved_at is not None

    nonce, err = _validate_optional_nonce(raw.get("nonce"), limits.max_nonce_length)
    if err is not None:
        return None, err

    digest, err = _validate_optional_hex_digest(raw.get("digest"), "origin.digest")
    if err is not None:
        return None, err

    return (
        TaintOriginRecord(
            source=source,
            channel=channel,  # type: ignore[arg-type]
            trust_tier=trust_tier,  # type: ignore[arg-type]
            retrieved_at=retrieved_at,
            nonce=nonce,
            digest=digest,
        ),
        None,
    )


def _verify_hop_record(
    raw: Any, expected_hop_number: int, limits: TaintLimits
) -> tuple[TaintHop | None, TaintVerificationResult | None]:
    if not isinstance(raw, Mapping):
        return None, _fail("TAINT_HOP_CHAIN_INVALID", "hop entry must be an object")
    for key in raw.keys():
        if key not in _EXPECTED_HOP_KEYS:
            return None, _fail(
                "TAINT_HOP_CHAIN_INVALID", f'unexpected hop field "{key}"'
            )
    hop_num = raw.get("hop")
    if not _is_strict_int(hop_num) or hop_num != expected_hop_number:
        return None, _fail(
            "TAINT_HOP_CHAIN_INVALID",
            f"hop number mismatch: expected {expected_hop_number}, got {hop_num!r}",
        )
    actor, err = _validate_provenance_string(
        raw.get("actor"), "hop.actor", limits.max_field_length
    )
    if err is not None:
        return None, err
    assert actor is not None

    operation, err = _validate_provenance_string(
        raw.get("operation"), "hop.operation", limits.max_field_length
    )
    if err is not None:
        return None, err
    assert operation is not None

    timestamp, err = _validate_timestamp(raw.get("timestamp"), "hop.timestamp")
    if err is not None:
        return None, err
    assert timestamp is not None

    input_count = raw.get("inputCount")
    if not _is_strict_int(input_count) or input_count < 1:
        return None, _fail(
            "TAINT_HOP_CHAIN_INVALID", "hop.inputCount must be a positive integer"
        )
    prev_digest, err = _validate_optional_hex_digest(
        raw.get("prevDigest"), "hop.prevDigest"
    )
    if err is not None:
        return None, _fail(
            "TAINT_HOP_CHAIN_INVALID",
            "hop.prevDigest must be a 64-hex SHA-256 string or null",
        )

    return (
        TaintHop(
            hop=expected_hop_number,
            actor=actor,
            operation=operation,
            timestamp=timestamp,
            input_count=input_count,
            prev_digest=prev_digest,
        ),
        None,
    )


def _check_monotonic_transition(
    previous: TaintMetadata, next_meta: TaintMetadata
) -> TaintVerificationResult | None:
    if _trust_rank(next_meta.trust_tier) < _trust_rank(previous.trust_tier):
        return _fail(
            "TAINT_ORIGIN_DOWNGRADE_DENIED",
            f'trustTier downgraded from "{previous.trust_tier}" to "{next_meta.trust_tier}"',
            trust_tier=next_meta.trust_tier,
            untrusted_origin=next_meta.untrusted_origin,
        )
    if previous.untrusted_origin and not next_meta.untrusted_origin:
        return _fail(
            "TAINT_ORIGIN_DOWNGRADE_DENIED",
            "untrustedOrigin flag cannot be cleared during propagation",
            trust_tier=next_meta.trust_tier,
            untrusted_origin=next_meta.untrusted_origin,
        )
    next_tags = set(next_meta.tags)
    for tag in previous.tags:
        if tag not in next_tags:
            return _fail(
                "TAINT_ORIGIN_DOWNGRADE_DENIED",
                f'required taint tag "{tag}" was dropped during propagation',
                trust_tier=next_meta.trust_tier,
                untrusted_origin=next_meta.untrusted_origin,
            )
    next_origins = {_serialize_origin_canonical(o) for o in next_meta.origins}
    for origin in previous.origins:
        if _serialize_origin_canonical(origin) not in next_origins:
            return _fail(
                "TAINT_ORIGIN_DOWNGRADE_DENIED",
                f'origin provenance "{origin.source}" was dropped during propagation',
                trust_tier=next_meta.trust_tier,
                untrusted_origin=next_meta.untrusted_origin,
            )
    if len(next_meta.hops) < len(previous.hops):
        return _fail(
            "TAINT_HOP_CHAIN_INVALID",
            f"hop chain truncated from {len(previous.hops)} to {len(next_meta.hops)}",
            trust_tier=next_meta.trust_tier,
            untrusted_origin=next_meta.untrusted_origin,
        )
    next_hops = {_hop_identity_key(h) for h in next_meta.hops}
    for hop in previous.hops:
        if _hop_identity_key(hop) not in next_hops:
            return _fail(
                "TAINT_HOP_CHAIN_INVALID",
                f'ancestor hop by "{hop.actor}" ({hop.operation}) was dropped from hop chain',
                trust_tier=next_meta.trust_tier,
                untrusted_origin=next_meta.untrusted_origin,
            )
    return None


_UNSET = object()


def verify_taint_metadata(
    metadata: Any,
    *,
    payload: Any = _UNSET,
    previous: TaintMetadata | Mapping[str, Any] | None = None,
    require_payload_digest: bool = False,
    require_untrusted_origin: bool = False,
    allow_untrusted: bool = True,
    required_tags: Sequence[str] | None = None,
    limits: TaintLimits | None = None,
) -> TaintVerificationResult:
    """Fail-closed verifier for TaintMetadata (schema, invariants, anti-spoof, digest, limits)."""
    if metadata is None:
        return _fail("TAINT_METADATA_MISSING", "taint metadata is missing")
    raw: Any = metadata.to_dict() if isinstance(metadata, TaintMetadata) else metadata
    if not isinstance(raw, Mapping):
        return _fail(
            "TAINT_METADATA_INVALID", "taint metadata must be a plain object"
        )
    for key in raw.keys():
        if key not in _EXPECTED_TAINT_KEYS:
            return _fail("TAINT_METADATA_INVALID", f'unexpected taint field "{key}"')
    schema_version = raw.get("schemaVersion")
    if not _is_strict_int(schema_version) or schema_version != TAINT_SCHEMA_VERSION:
        return _fail(
            "TAINT_METADATA_INVALID",
            f"unsupported taint schemaVersion: {schema_version!r}",
        )

    resolved = _resolve_limits(limits)

    trust_tier = raw.get("trustTier")
    if not isinstance(trust_tier, str) or trust_tier not in _VALID_TRUST_TIERS:
        return _fail("TAINT_METADATA_INVALID", "invalid trustTier")

    untrusted_origin = raw.get("untrustedOrigin")
    if not isinstance(untrusted_origin, bool):
        return _fail("TAINT_METADATA_INVALID", "untrustedOrigin must be a boolean")

    raw_tags = raw.get("tags")
    if not isinstance(raw_tags, (list, tuple)):
        return _fail("TAINT_METADATA_INVALID", "tags must be an array")
    if len(raw_tags) > resolved.max_tags:
        return _fail(
            "TAINT_LIMIT_EXCEEDED",
            f"tags length {len(raw_tags)} exceeds limit of {resolved.max_tags}",
        )
    tags: list[str] = []
    tag_set: set[str] = set()
    for raw_tag in raw_tags:
        val, err = _validate_tag(raw_tag, resolved.max_tag_length)
        if err is not None:
            return err
        assert val is not None
        if val in tag_set:
            return _fail("TAINT_METADATA_INVALID", f'duplicate taint tag "{val}"')
        tag_set.add(val)
        tags.append(val)

    raw_origins = raw.get("origins")
    if not isinstance(raw_origins, (list, tuple)):
        return _fail("TAINT_METADATA_INVALID", "origins must be an array")
    if len(raw_origins) > resolved.max_origins:
        return _fail(
            "TAINT_LIMIT_EXCEEDED",
            f"origins length {len(raw_origins)} exceeds limit of {resolved.max_origins}",
        )
    origins: list[TaintOriginRecord] = []
    max_origin_tier: TaintTrustTier | None = None
    for raw_origin in raw_origins:
        origin_obj, err = _verify_origin_record(raw_origin, resolved)
        if err is not None:
            return err
        assert origin_obj is not None
        origins.append(origin_obj)
        max_origin_tier = (
            _max_trust_tier(max_origin_tier, origin_obj.trust_tier)
            if max_origin_tier is not None
            else origin_obj.trust_tier
        )

    raw_hops = raw.get("hops")
    if not isinstance(raw_hops, (list, tuple)) or len(raw_hops) == 0:
        return _fail("TAINT_HOP_CHAIN_INVALID", "hops must be a non-empty array")
    if len(raw_hops) > resolved.max_hops:
        return _fail(
            "TAINT_LIMIT_EXCEEDED",
            f"hops length {len(raw_hops)} exceeds limit of {resolved.max_hops}",
        )
    hops: list[TaintHop] = []
    for idx, raw_hop in enumerate(raw_hops):
        hop_obj, err = _verify_hop_record(raw_hop, idx + 1, resolved)
        if err is not None:
            return err
        assert hop_obj is not None
        hops.append(hop_obj)

    if len(origins) == 0:
        return _fail(
            "TAINT_METADATA_MISSING",
            "origins must contain at least one provenance entry",
        )

    typed_tier: TaintTrustTier = trust_tier  # type: ignore[assignment]
    has_untrusted_tag = UNTRUSTED_ORIGIN_TAG in tag_set
    if typed_tier != "untrusted" and (untrusted_origin or has_untrusted_tag):
        return _fail(
            "TAINT_TRUST_FORGERY_DENIED",
            f'claimed trustTier "{typed_tier}" conflicts with untrusted_origin taint',
            trust_tier=typed_tier,
            untrusted_origin=untrusted_origin,
        )
    if max_origin_tier is not None and _trust_rank(max_origin_tier) > _trust_rank(
        typed_tier
    ):
        return _fail(
            "TAINT_TRUST_FORGERY_DENIED",
            f'claimed trustTier "{typed_tier}" is higher-trust than origin record "{max_origin_tier}"',
            trust_tier=typed_tier,
            untrusted_origin=untrusted_origin,
        )
    if typed_tier == "untrusted" and (not untrusted_origin or not has_untrusted_tag):
        return _fail(
            "TAINT_ORIGIN_DOWNGRADE_DENIED",
            f'untrusted payload must set untrustedOrigin=true and include "{UNTRUSTED_ORIGIN_TAG}" tag',
            trust_tier=typed_tier,
            untrusted_origin=untrusted_origin,
        )

    payload_digest, err = _validate_optional_hex_digest(
        raw.get("payloadDigest"), "payloadDigest"
    )
    if err is not None:
        return err

    actual_digest, err = _validate_optional_hex_digest(raw.get("digest"), "digest")
    if err is not None or actual_digest is None:
        return _fail(
            "TAINT_METADATA_INVALID",
            "digest must be a 64-character lowercase hex SHA-256 string",
        )

    current = _build_final_metadata(
        trust_tier=typed_tier,
        untrusted_origin=untrusted_origin,
        tags=tuple(tags),
        origins=tuple(origins),
        hops=tuple(hops),
        payload_digest=payload_digest,
    )
    if actual_digest != current.digest:
        return _fail(
            "TAINT_DIGEST_MISMATCH",
            "taint metadata digest does not match canonical provenance fields",
            trust_tier=typed_tier,
            untrusted_origin=untrusted_origin,
        )

    if require_payload_digest and payload_digest is None:
        return _fail(
            "TAINT_METADATA_MISSING",
            "payloadDigest is required by policy",
            trust_tier=typed_tier,
            untrusted_origin=untrusted_origin,
        )

    if payload is not _UNSET and payload_digest is not None:
        try:
            computed_payload = compute_payload_digest(
                payload, max_depth=resolved.max_depth
            )
        except TaintVerificationError as exc:
            return exc.result
        if computed_payload != payload_digest:
            return _fail(
                "TAINT_DIGEST_MISMATCH",
                "payloadDigest does not match actual payload contents",
                trust_tier=typed_tier,
                untrusted_origin=untrusted_origin,
            )

    if previous is not None:
        prev_obj, prev_res = _coerce_verified_metadata(previous, resolved)
        if prev_obj is None:
            return _fail(
                prev_res.code or "TAINT_METADATA_INVALID",
                f"previous taint metadata invalid: {prev_res.reason}",
            )
        transition_err = _check_monotonic_transition(prev_obj, current)
        if transition_err is not None:
            return transition_err

    if require_untrusted_origin and (not untrusted_origin or not has_untrusted_tag):
        return _fail(
            "TAINT_ORIGIN_DOWNGRADE_DENIED",
            f'policy requires "{UNTRUSTED_ORIGIN_TAG}" taint metadata',
            trust_tier=typed_tier,
            untrusted_origin=untrusted_origin,
        )

    if not allow_untrusted and (typed_tier == "untrusted" or untrusted_origin):
        return _fail(
            "TAINT_ORIGIN_DOWNGRADE_DENIED",
            "untrusted_origin payload rejected at privileged trusted-only boundary",
            trust_tier=typed_tier,
            untrusted_origin=untrusted_origin,
        )

    if required_tags is not None:
        for req_tag in required_tags:
            if req_tag not in tag_set:
                return _fail(
                    "TAINT_ORIGIN_DOWNGRADE_DENIED",
                    f'missing required taint tag "{req_tag}"',
                    trust_tier=typed_tier,
                    untrusted_origin=untrusted_origin,
                )

    return TaintVerificationResult(
        valid=True,
        trust_tier=typed_tier,
        untrusted_origin=untrusted_origin,
    )


def verify_tainted_payload(
    value: Any,
    *,
    previous: TaintMetadata | Mapping[str, Any] | None = None,
    require_payload_digest: bool = False,
    require_untrusted_origin: bool = False,
    allow_untrusted: bool = True,
    required_tags: Sequence[str] | None = None,
    limits: TaintLimits | None = None,
) -> TaintVerificationResult:
    """Fail-closed verifier for a TaintedPayload or `{payload, taint}` mapping."""
    if isinstance(value, TaintedPayload):
        payload: Any = value.payload
        raw_taint: Any = value.taint
    elif isinstance(value, Mapping):
        if "taint" not in value or value.get("taint") is None:
            return _fail(
                "TAINT_METADATA_MISSING",
                "tainted payload is missing required taint metadata",
            )
        if "payload" not in value:
            return _fail(
                "TAINT_METADATA_INVALID",
                "tainted payload is missing payload field",
            )
        payload = value["payload"]
        raw_taint = value["taint"]
    else:
        return _fail(
            "TAINT_METADATA_MISSING",
            "tainted payload must be an object with payload and taint",
        )

    resolved = _resolve_limits(limits)
    meta_check = verify_taint_metadata(
        raw_taint,
        payload=payload,
        previous=previous,
        require_payload_digest=require_payload_digest,
        require_untrusted_origin=require_untrusted_origin,
        allow_untrusted=allow_untrusted,
        required_tags=required_tags,
        limits=resolved,
    )
    if not meta_check.valid:
        return meta_check

    scan = scan_nested_taint(payload, limits=resolved)
    if scan.limit_exceeded:
        return _fail(
            "TAINT_LIMIT_EXCEEDED",
            scan.invalid_node_reason or "payload limit exceeded",
        )
    if scan.invalid_node_reason is not None:
        return _fail("TAINT_METADATA_INVALID", scan.invalid_node_reason)

    assert meta_check.trust_tier is not None
    outer_tier = meta_check.trust_tier
    if outer_tier != "untrusted":
        if scan.found_untrusted_envelope:
            return _fail(
                "TAINT_TRUST_FORGERY_DENIED",
                f'payload claiming trustTier "{outer_tier}" contains untrusted envelope markers',
                trust_tier=outer_tier,
                untrusted_origin=False,
            )
        if scan.max_trust_tier is not None and _trust_rank(
            scan.max_trust_tier
        ) > _trust_rank(outer_tier):
            return _fail(
                "TAINT_TRUST_FORGERY_DENIED",
                f'payload claiming trustTier "{outer_tier}" embeds "{scan.max_trust_tier}" tainted content',
                trust_tier=outer_tier,
                untrusted_origin=False,
            )

    return meta_check


def assert_taint_metadata(
    metadata: Any,
    *,
    payload: Any = _UNSET,
    previous: TaintMetadata | Mapping[str, Any] | None = None,
    require_payload_digest: bool = False,
    require_untrusted_origin: bool = False,
    allow_untrusted: bool = True,
    required_tags: Sequence[str] | None = None,
    limits: TaintLimits | None = None,
) -> TaintMetadata:
    """Assert metadata passes fail-closed taint verification and return a TaintMetadata."""
    result = verify_taint_metadata(
        metadata,
        payload=payload,
        previous=previous,
        require_payload_digest=require_payload_digest,
        require_untrusted_origin=require_untrusted_origin,
        allow_untrusted=allow_untrusted,
        required_tags=required_tags,
        limits=limits,
    )
    if not result.valid:
        raise TaintVerificationError(result)
    resolved = _resolve_limits(limits)
    obj, _ = _coerce_verified_metadata(metadata, resolved)
    assert obj is not None
    return obj


def assert_tainted_payload(
    value: Any,
    *,
    previous: TaintMetadata | Mapping[str, Any] | None = None,
    require_payload_digest: bool = False,
    require_untrusted_origin: bool = False,
    allow_untrusted: bool = True,
    required_tags: Sequence[str] | None = None,
    limits: TaintLimits | None = None,
) -> TaintedPayload[Any]:
    """Assert value passes fail-closed tainted-payload verification and return TaintedPayload."""
    result = verify_tainted_payload(
        value,
        previous=previous,
        require_payload_digest=require_payload_digest,
        require_untrusted_origin=require_untrusted_origin,
        allow_untrusted=allow_untrusted,
        required_tags=required_tags,
        limits=limits,
    )
    if not result.valid:
        raise TaintVerificationError(result)
    if isinstance(value, TaintedPayload):
        return value
    resolved = _resolve_limits(limits)
    taint_obj, _ = _coerce_verified_metadata(value["taint"], resolved)
    assert taint_obj is not None
    return TaintedPayload(payload=value["payload"], taint=taint_obj)


def assert_taint_transition(
    previous: TaintMetadata | Mapping[str, Any],
    next_meta: TaintMetadata | Mapping[str, Any],
    *,
    require_payload_digest: bool = False,
    require_untrusted_origin: bool = False,
    allow_untrusted: bool = True,
    required_tags: Sequence[str] | None = None,
    limits: TaintLimits | None = None,
) -> TaintMetadata:
    """Enforce a fail-closed monotonic taint transition from previous to next_meta."""
    return assert_taint_metadata(
        next_meta,
        previous=previous,
        require_payload_digest=require_payload_digest,
        require_untrusted_origin=require_untrusted_origin,
        allow_untrusted=allow_untrusted,
        required_tags=required_tags,
        limits=limits,
    )


def is_untrusted_tainted(value: Any) -> bool:
    """Return True if value carries valid or hinted untrusted_origin taint."""
    if isinstance(value, str):
        return _has_untrusted_envelope_marker(value)
    if isinstance(value, UntrustedContentEnvelope):
        return True
    if isinstance(value, TaintedPayload):
        if (
            value.taint.untrusted_origin
            or value.taint.trust_tier == "untrusted"
            or UNTRUSTED_ORIGIN_TAG in value.taint.tags
        ):
            return True
        scan = scan_nested_taint(value.payload)
        return scan.found_untrusted_envelope or scan.max_trust_tier == "untrusted"
    if isinstance(value, TaintMetadata):
        return (
            value.untrusted_origin
            or value.trust_tier == "untrusted"
            or UNTRUSTED_ORIGIN_TAG in value.tags
        )
    if isinstance(value, Mapping):
        raw_taint = value.get("taint")
        if isinstance(raw_taint, TaintMetadata):
            if (
                raw_taint.untrusted_origin
                or raw_taint.trust_tier == "untrusted"
                or UNTRUSTED_ORIGIN_TAG in raw_taint.tags
            ):
                return True
            scan = scan_nested_taint(value.get("payload"))
            return scan.found_untrusted_envelope or scan.max_trust_tier == "untrusted"
        if isinstance(raw_taint, Mapping):
            if _has_untrusted_taint_hint(raw_taint):
                return True
            scan = scan_nested_taint(value.get("payload"))
            return scan.found_untrusted_envelope or scan.max_trust_tier == "untrusted"
        return _has_untrusted_taint_hint(value)
    return False


def format_taint_header(metadata: TaintMetadata | Mapping[str, Any]) -> str:
    """Format a verified TaintMetadata record as a deterministic single-line canonical header."""
    verified = assert_taint_metadata(metadata)
    short_digest = verified.digest[:12]
    tags_part = ",".join(verified.tags) if verified.tags else "none"
    return (
        f"[TAINT trust={verified.trust_tier} tags={tags_part} "
        f"origins={len(verified.origins)} hops={len(verified.hops)} "
        f"digest={short_digest}]"
    )
