"""FATF Supervision Best Practices evidence pack exporter with SAR anti-tipping-off redaction."""

from __future__ import annotations

import csv
import hashlib
import io
import re
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import Field

from src.auth.principal import Principal
from src.protocol.canonical import canonical_bytes
from src.protocol.discovery_profile import parse_target
from src.protocol.transfer import Record
from src.registry.poseidon import BN254_SCALAR_FIELD
from src.storage.database import Database
from src.storage.pilot_cipher import RecordCipher
from src.storage.worm_audit import (
    GENESIS_HASH,
    WormAuditCheckpoint,
    WormAuditLedger,
    checkpoint_key_id,
    compute_worm_entry_hash,
    is_reserved_system_event_type,
    sign_worm_checkpoint,
    verify_worm_checkpoint,
)

SUPERVISOR_PACK_SIGNING_DOMAIN = b"clearproof/supervisor-pack/v1\0"


def _pack_signing_bytes(
    *,
    tenant_id: str,
    exported_at: int,
    checkpoint: WormAuditCheckpoint,
    entries_sha256: str,
    csv_sha256: str,
    supervision_summary: dict[str, Any],
) -> bytes:
    """Canonical domain-separated manifest authenticated by ``pack_signature``."""
    return SUPERVISOR_PACK_SIGNING_DOMAIN + canonical_bytes(
        {
            "schema_version": "clearproof-supervisor-evidence-pack-v1",
            "tenant_id": tenant_id,
            "exported_at": exported_at,
            "key_id": checkpoint.key_id,
            "from_sequence": checkpoint.from_sequence,
            "to_sequence": checkpoint.to_sequence,
            "entry_count": checkpoint.entry_count,
            "head_hash": checkpoint.head_hash,
            "entries_sha256": entries_sha256,
            "csv_sha256": csv_sha256,
            "supervision_summary": supervision_summary,
        }
    )


def sign_supervisor_pack_manifest(
    *,
    tenant_id: str,
    exported_at: int,
    checkpoint: WormAuditCheckpoint,
    entries_sha256: str,
    csv_sha256: str,
    supervision_summary: dict[str, Any],
    signing_key: Ed25519PrivateKey,
) -> str:
    """Sign the exported supervisor pack manifest (entries, CSV, summary, and checkpoint bounds)."""
    return signing_key.sign(
        _pack_signing_bytes(
            tenant_id=tenant_id,
            exported_at=exported_at,
            checkpoint=checkpoint,
            entries_sha256=entries_sha256,
            csv_sha256=csv_sha256,
            supervision_summary=supervision_summary,
        )
    ).hex()


# BSA § 5318(g)(2) anti-tipping-off & raw-PII keys strictly stripped from external supervisor packs.
FORBIDDEN_EXPORT_KEYS = frozenset(
    {
        "sar_review_flag",
        "sar_risk_score",
        "sar_reasons",
        "sar_filed",
        "sar_advisory",
        "raw_pii",
        "originator_name",
        "beneficiary_name",
        "originator_address",
        "beneficiary_address",
    }
)

# Event-specific safe structured metadata allowlists for the 14 internal system WORM event types.
# Free-form admin/caller strings (such as ``reason`` on ``root_quorum_halt_cleared``) are omitted.
SYSTEM_EVENT_EXPORT_METADATA_KEYS: dict[str, frozenset[str]] = {
    "api_key_created": frozenset({"actor_id", "delegated_by", "role_count"}),
    "api_key_revoked": frozenset({"actor_id", "delegated_by"}),
    "api_key_rotated": frozenset({"actor_id", "delegated_by", "replaced_key_id"}),
    "authorization_consumed": frozenset({"delegated_by", "outcome", "policy_digest", "recipient_key_id"}),
    "credential_enrolled": frozenset({"delegated_by", "issuer_did"}),
    "credential_revoked": frozenset({"delegated_by", "reason_code"}),
    "policy_activated": frozenset({"delegated_by", "policy_digest", "revision"}),
    "root_quorum_disagreement_halt": frozenset({"conflicting_root_count", "conflicting_roots", "delegated_by", "kind"}),
    "root_quorum_halt_cleared": frozenset({"delegated_by", "kind"}),
    "root_quorum_published": frozenset({"attestation_count", "delegated_by", "kind", "revision", "root", "threshold"}),
    "sanctions_rescreen_completed": frozenset(
        {
            "delegated_by",
            "hit_credential_count",
            "hit_session_count",
            "revoked_credential_count",
            "sanctions_root",
            "scanned_credentials",
            "scanned_sessions",
        }
    ),
    "transfer_event_ingested": frozenset({"delegated_by", "dimension", "event_id", "provenance", "source_id", "state"}),
    "wallet_ownership_revoked": frozenset({"credential_id", "delegated_by"}),
    "wallet_ownership_verified": frozenset({"credential_id", "delegated_by", "method"}),
}

SYSTEM_EXPORT_METADATA_KEYS = frozenset().union(*SYSTEM_EVENT_EXPORT_METADATA_KEYS.values())
# System events whose transfer_ref is a trusted server-computed digest or server-generated
# random nonce (excludes externally supplied transfer_ids and credential_nonces, plus
# scope-formatted refs on root_quorum_disagreement_halt).
SYSTEM_TRUSTED_DIGEST_REF_EVENTS = frozenset(SYSTEM_EVENT_EXPORT_METADATA_KEYS) - {
    "credential_enrolled",
    "credential_revoked",
    "transfer_event_ingested",
    "root_quorum_disagreement_halt",
}

# Strict structured allowlist for caller-authored and legacy entries: only typed hashes, DIDs,
# enums, and positive integer revisions survive; nested containers and arbitrary text are stripped.
CALLER_EXPORT_METADATA_KEYS = frozenset(
    {
        "credential_id",
        "delegated_by",
        "event_id",
        "issuer_did",
        "outcome",
        "policy_digest",
        "recipient_key_id",
        "revision",
    }
)
ALLOWED_EXPORT_METADATA_KEYS = SYSTEM_EXPORT_METADATA_KEYS

SAFE_TRANSFER_REF_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,127}$")
SYSTEM_QUORUM_SCOPE_REF_RE = re.compile(r"^(issuance-root|issuer-root|sanctions-root):[1-9][0-9]{0,18}$")
HEX32_RE = re.compile(r"^[0-9a-f]{64}$")
OPAQUE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
SCALAR_RE = re.compile(r"^(0|[1-9][0-9]{0,77})$")
ALLOWED_OUTCOME_VALUES = frozenset(
    {"ALLOW", "DENY", "INDETERMINATE", "accepted", "rejected", "information-requested", "pending", "timeout"}
)
ALLOWED_REVOCATION_REASON_CODES = frozenset(
    {
        "administrative",
        "customer-request",
        "customer_request",
        "issuer-revoked",
        "issuer_revoked",
        "key-compromise",
        "key_compromise",
        "kyc-expired",
        "kyc_expired",
        "kyc-failed",
        "kyc_failed",
        "sanctions-hit",
        "sanctions_hit",
        "superseded",
    }
)
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def _is_canonical_did_web(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith("did:web:"):
        return False
    try:
        return parse_target(value).did == value
    except Exception:
        return False


def _is_bn254_scalar(value: Any) -> bool:
    return isinstance(value, str) and bool(SCALAR_RE.fullmatch(value)) and int(value) < BN254_SCALAR_FIELD


def _is_safe_caller_metadata_value(key: str, value: Any) -> bool:
    if key == "outcome":
        return isinstance(value, str) and value in ALLOWED_OUTCOME_VALUES
    if key in ("policy_digest", "credential_id", "recipient_key_id", "event_id"):
        return isinstance(value, str) and bool(HEX32_RE.fullmatch(value))
    if key == "issuer_did":
        return _is_canonical_did_web(value)
    if key == "delegated_by":
        return isinstance(value, str) and bool(OPAQUE_ID_RE.fullmatch(value))
    return type(value) is int and 1 <= value < 2**53


def _is_safe_system_metadata_value(key: str, value: Any) -> bool:
    if key == "conflicting_roots":
        return isinstance(value, list) and all(_is_bn254_scalar(item) for item in value)
    if key == "reason_code":
        return isinstance(value, str) and value in ALLOWED_REVOCATION_REASON_CODES
    if isinstance(value, (dict, list)):
        return False
    return True


def redact_sar_metadata(
    value: Any,
    *,
    allowed_keys: frozenset[str] = CALLER_EXPORT_METADATA_KEYS,
    strict_caller_schema: bool = False,
    system_schema: bool = False,
) -> tuple[Any, int]:
    """Allowlist-sanitize metadata for external supervisor export, returning (cleaned, redacted_count)."""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        removed = 0
        for key, item in value.items():
            if key in FORBIDDEN_EXPORT_KEYS or key not in allowed_keys:
                removed += 1
                continue
            if strict_caller_schema:
                if not _is_safe_caller_metadata_value(key, item):
                    removed += 1
                    continue
                cleaned[key] = item
                continue
            if system_schema:
                if not _is_safe_system_metadata_value(key, item):
                    removed += 1
                    continue
                cleaned[key] = item
                continue
            sub_clean, sub_removed = redact_sar_metadata(item, allowed_keys=allowed_keys)
            cleaned[key] = sub_clean
            removed += sub_removed
        return cleaned, removed
    if isinstance(value, list):
        items = []
        removed = 0
        for item in value:
            sub_clean, sub_removed = redact_sar_metadata(item, allowed_keys=allowed_keys)
            items.append(sub_clean)
            removed += sub_removed
        return items, removed
    return value, 0


def _contains_forbidden_keys(value: Any) -> bool:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in FORBIDDEN_EXPORT_KEYS or _contains_forbidden_keys(item):
                return True
        return False
    if isinstance(value, list):
        return any(_contains_forbidden_keys(item) for item in value)
    return False


def _csv_safe_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula triggers on string cells before CSV serialization."""
    if not isinstance(value, str) or not value:
        return value
    if value[0] in _CSV_FORMULA_PREFIXES or value.lstrip(" \t\r\n").startswith(_CSV_FORMULA_PREFIXES):
        return "'" + value
    return value


def _render_csv(entries: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        ["sequence", "entry_id", "entry_origin", "event_type", "actor_id", "transfer_ref", "occurred_at", "entry_hash"]
    )
    for entry in entries:
        writer.writerow(
            [
                _csv_safe_cell(entry["sequence"]),
                _csv_safe_cell(entry["entry_id"]),
                _csv_safe_cell(entry["entry_origin"]),
                _csv_safe_cell(entry["event_type"]),
                _csv_safe_cell(entry["actor_id"]),
                _csv_safe_cell(entry["transfer_ref"]),
                _csv_safe_cell(entry["occurred_at"]),
                _csv_safe_cell(entry["entry_hash"]),
            ]
        )
    return buf.getvalue()


class SupervisorExportRequest(Record):
    max_entries: int = Field(default=1000, strict=True, ge=1, le=5000)


class SupervisorExportService:
    """Builds verifiable FATF supervision evidence packs from the tenant's WORM audit ledger."""

    def __init__(self, db: Database, cipher: RecordCipher, principal: Principal):
        self._principal = Principal.model_validate(principal)
        self._ledger = WormAuditLedger(db, cipher, self._principal)

    async def export_pack(
        self,
        signing_key: Ed25519PrivateKey,
        *,
        exported_at: int,
        max_entries: int = 1000,
    ) -> dict[str, Any]:
        for role in ("evidence:export", "evidence:read", "evidence:decrypt"):
            self._principal.require(role)
        if type(exported_at) is not int or exported_at < 0:
            raise ValueError("Invalid export timestamp")
        verification = await self._ledger.verify_chain()
        if not verification["valid"] or verification["entry_count"] == 0:
            raise ValueError("WORM audit chain is empty or failed integrity verification")
        verified_head = verification["entry_count"]
        raw_entries = await self._ledger.list_entries(after_sequence=0, limit=min(max_entries, verified_head))
        if (
            not raw_entries
            or raw_entries[0]["sequence"] != 1
            or raw_entries[-1]["sequence"] != len(raw_entries)
            or raw_entries[-1]["sequence"] > verified_head
        ):
            raise ValueError("WORM audit chain is empty or failed integrity verification")
        # Sign exactly the exported range so offline verifiers can bind every entry to
        # the signature, including partial (max_entries) exports and entries appended
        # after the listing above.
        last_entry = raw_entries[-1]
        checkpoint = sign_worm_checkpoint(
            tenant_id=self._principal.tenant_id,
            from_sequence=1,
            to_sequence=last_entry["sequence"],
            entry_count=len(raw_entries),
            head_hash=last_entry["entry_hash"],
            signed_at=exported_at,
            signing_key=signing_key,
        )

        exported_entries: list[dict[str, Any]] = []
        redacted_fields = 0
        for entry in raw_entries:
            entry_origin = entry.get("entry_origin", "legacy")
            is_system = entry_origin == "system"
            if is_system:
                event_keys = SYSTEM_EVENT_EXPORT_METADATA_KEYS.get(entry["event_type"], frozenset())
                clean_meta, removed = redact_sar_metadata(
                    entry["metadata"],
                    allowed_keys=event_keys,
                    system_schema=True,
                )
            else:
                clean_meta, removed = redact_sar_metadata(
                    entry["metadata"],
                    allowed_keys=CALLER_EXPORT_METADATA_KEYS,
                    strict_caller_schema=True,
                )
            raw_ref = entry["transfer_ref"]
            if (
                is_system
                and isinstance(raw_ref, str)
                and (
                    (entry["event_type"] in SYSTEM_TRUSTED_DIGEST_REF_EVENTS and HEX32_RE.fullmatch(raw_ref))
                    or (
                        entry["event_type"] == "root_quorum_disagreement_halt"
                        and SYSTEM_QUORUM_SCOPE_REF_RE.fullmatch(raw_ref)
                    )
                )
            ):
                exported_ref = raw_ref
            else:
                exported_ref = f"ref:{entry['entry_id'][:16]}"
                removed += 1
            redacted_fields += removed
            exported_entries.append(
                {
                    "sequence": entry["sequence"],
                    "entry_id": entry["entry_id"],
                    "prev_hash": entry["prev_hash"],
                    "entry_hash": entry["entry_hash"],
                    "entry_origin": entry_origin,
                    "event_type": entry["event_type"],
                    "actor_id": entry["actor_id"],
                    "transfer_ref": exported_ref,
                    "occurred_at": entry["occurred_at"],
                    "metadata": clean_meta,
                    "metadata_redacted": removed > 0,
                }
            )

        csv_text = _render_csv(exported_entries)
        entries_sha256 = hashlib.sha256(canonical_bytes(exported_entries)).hexdigest()
        csv_sha256 = hashlib.sha256(csv_text.encode("utf-8")).hexdigest()
        supervision_summary = {
            "framework": "FATF-R15-R16-Supervision-2025",
            "chain_verified": True,
            "entry_count": len(exported_entries),
            "total_ledger_entries": verification["entry_count"],
            "sar_anti_tipping_off_enforced": True,
            "redacted_field_count": redacted_fields,
            "first_occurred_at": exported_entries[0]["occurred_at"],
            "last_occurred_at": exported_entries[-1]["occurred_at"],
        }
        pack_signature = sign_supervisor_pack_manifest(
            tenant_id=self._principal.tenant_id,
            exported_at=exported_at,
            checkpoint=checkpoint,
            entries_sha256=entries_sha256,
            csv_sha256=csv_sha256,
            supervision_summary=supervision_summary,
            signing_key=signing_key,
        )

        return {
            "schema_version": "clearproof-supervisor-evidence-pack-v1",
            "tenant_id": self._principal.tenant_id,
            "exported_at": exported_at,
            "checkpoint": checkpoint.model_dump(mode="json"),
            "entries": exported_entries,
            "csv": csv_text,
            "checksums": {
                "entries_sha256": entries_sha256,
                "csv_sha256": csv_sha256,
            },
            "supervision_summary": supervision_summary,
            "pack_signature": pack_signature,
        }


def _verify_pack_signature(
    *,
    pack: dict[str, Any],
    checkpoint: WormAuditCheckpoint,
    entries_sha256: str,
    csv_sha256: str,
    public_key: Ed25519PublicKey,
) -> bool:
    sig_hex = pack.get("pack_signature")
    if (
        not isinstance(sig_hex, str)
        or not re.fullmatch(r"[0-9a-f]{128}", sig_hex)
        or checkpoint.key_id != checkpoint_key_id(public_key.public_bytes_raw())
    ):
        return False
    try:
        sig_bytes = bytes.fromhex(sig_hex)
        manifest_bytes = _pack_signing_bytes(
            tenant_id=pack["tenant_id"],
            exported_at=pack["exported_at"],
            checkpoint=checkpoint,
            entries_sha256=entries_sha256,
            csv_sha256=csv_sha256,
            supervision_summary=pack["supervision_summary"],
        )
        public_key.verify(sig_bytes, manifest_bytes)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_supervisor_pack(pack: dict[str, Any], public_key: Ed25519PublicKey) -> dict[str, Any]:
    """Offline verification of a supervisor evidence pack (checksums, chain, SAR redaction, signatures)."""
    reasons: list[str] = []
    if not isinstance(pack, dict) or pack.get("schema_version") != "clearproof-supervisor-evidence-pack-v1":
        return {"valid": False, "reasons": ["invalid_schema"]}

    entries = pack.get("entries")
    csv_text = pack.get("csv")
    checksums = pack.get("checksums")
    checkpoint_data = pack.get("checkpoint")
    tenant_id = pack.get("tenant_id")
    exported_at = pack.get("exported_at")
    supervision_summary = pack.get("supervision_summary")
    if (
        not isinstance(entries, list)
        or not entries
        or not isinstance(csv_text, str)
        or not isinstance(checksums, dict)
        or not isinstance(checkpoint_data, dict)
        or not isinstance(tenant_id, str)
        or not tenant_id
        or type(exported_at) is not int
        or exported_at < 0
        or not isinstance(supervision_summary, dict)
    ):
        return {"valid": False, "reasons": ["malformed_pack"]}

    computed_entries_sha = hashlib.sha256(canonical_bytes(entries)).hexdigest()
    computed_csv_sha = hashlib.sha256(csv_text.encode("utf-8")).hexdigest()
    if computed_entries_sha != checksums.get("entries_sha256"):
        reasons.append("entries_checksum_mismatch")
    if computed_csv_sha != checksums.get("csv_sha256"):
        reasons.append("csv_checksum_mismatch")
    if _contains_forbidden_keys(entries) or _contains_forbidden_keys(supervision_summary):
        reasons.append("forbidden_sar_or_pii_key_present")

    try:
        checkpoint = WormAuditCheckpoint.model_validate(checkpoint_data)
    except (ValueError, TypeError):
        return {"valid": False, "reasons": [*reasons, "invalid_checkpoint"]}

    if not verify_worm_checkpoint(checkpoint, public_key):
        reasons.append("invalid_checkpoint_signature")
    if checkpoint.tenant_id != tenant_id:
        reasons.append("checkpoint_tenant_mismatch")
    if not _verify_pack_signature(
        pack=pack,
        checkpoint=checkpoint,
        entries_sha256=computed_entries_sha,
        csv_sha256=computed_csv_sha,
        public_key=public_key,
    ):
        reasons.append("invalid_pack_signature")

    expected_prev = GENESIS_HASH
    expected_seq = 1
    for entry in entries:
        if entry.get("sequence") != expected_seq or entry.get("prev_hash") != expected_prev:
            reasons.append("broken_hash_chain")
            break
        if entry.get("entry_origin") == "caller" and is_reserved_system_event_type(str(entry.get("event_type", ""))):
            reasons.append("spoofed_system_event_type")
            break
        if not entry.get("metadata_redacted"):
            recomputed = compute_worm_entry_hash(
                tenant_id=pack["tenant_id"],
                sequence=entry["sequence"],
                prev_hash=entry["prev_hash"],
                event_type=entry["event_type"],
                actor_id=entry["actor_id"],
                transfer_ref=entry["transfer_ref"],
                occurred_at=entry["occurred_at"],
                metadata=entry["metadata"],
            )
            if recomputed != entry.get("entry_hash"):
                reasons.append("entry_hash_mismatch")
                break
        expected_prev = entry["entry_hash"]
        expected_seq += 1

    # The signed checkpoint must cover exactly the exported entries (1..N). Without
    # this, a fabricated or truncated chain of a different length would verify.
    if (
        checkpoint.from_sequence != 1
        or checkpoint.entry_count != len(entries)
        or checkpoint.to_sequence != len(entries)
    ):
        reasons.append("checkpoint_range_mismatch")
    if expected_prev != checkpoint.head_hash:
        reasons.append("head_hash_mismatch")

    return {"valid": len(reasons) == 0, "reasons": reasons}
