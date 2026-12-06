"""Single declarative registry for ``pilot_records.kind`` permissions and mutability.

Every user-accessible record kind stored in ``pilot_records`` must be declared
here with its required write role and mutability flag. System-internal kinds
(such as ``idempotency``) are listed in ``SYSTEM_PILOT_RECORD_KINDS``.

Architectural boundary tests assert exact parity between ``ALL_PILOT_RECORD_KINDS``
and the latest ``pilot_records_kind_check`` SQL ``CHECK`` constraint in
``src/storage/database.py``.
"""

from __future__ import annotations

from dataclasses import dataclass

from src.auth.principal import Role


@dataclass(frozen=True)
class PilotRecordKindSpec:
    write_role: Role
    mutable: bool = False


PILOT_RECORD_KINDS: dict[str, PilotRecordKindSpec] = {
    "enrollment-inventory": PilotRecordKindSpec(write_role="credential:issue", mutable=True),
    "wallet-challenge": PilotRecordKindSpec(write_role="credential:issue"),
    "wallet-challenge-slot": PilotRecordKindSpec(write_role="credential:issue"),
    "wallet-quota": PilotRecordKindSpec(write_role="credential:issue", mutable=True),
    "wallet-attestation": PilotRecordKindSpec(write_role="credential:issue"),
    "wallet-extension": PilotRecordKindSpec(write_role="credential:issue"),
    "wallet-delegation-log": PilotRecordKindSpec(write_role="credential:issue", mutable=True),
    "wallet-revocation": PilotRecordKindSpec(write_role="credential:revoke"),
    "credential": PilotRecordKindSpec(write_role="credential:issue"),
    "issuance-root": PilotRecordKindSpec(write_role="credential:issue", mutable=True),
    "proof": PilotRecordKindSpec(write_role="proof:generate"),
    "authorization-evidence": PilotRecordKindSpec(write_role="proof:generate"),
    "transfer": PilotRecordKindSpec(write_role="proof:generate"),
    "receipt": PilotRecordKindSpec(write_role="proof:generate"),
    "event": PilotRecordKindSpec(write_role="events:ingest"),
    "bilateral-intent": PilotRecordKindSpec(write_role="events:ingest", mutable=True),
    "provider-evidence": PilotRecordKindSpec(write_role="events:ingest"),
    "fact-evidence": PilotRecordKindSpec(write_role="facts:ingest"),
    "observation": PilotRecordKindSpec(write_role="observations:write"),
    "policy": PilotRecordKindSpec(write_role="policy:approve"),
    "policy-activation": PilotRecordKindSpec(write_role="policy:activate", mutable=True),
    "revocation": PilotRecordKindSpec(write_role="credential:revoke"),
    "issuer-root": PilotRecordKindSpec(write_role="tenant:admin", mutable=True),
    "sanctions-root": PilotRecordKindSpec(write_role="tenant:admin", mutable=True),
    "root-quorum": PilotRecordKindSpec(write_role="tenant:admin", mutable=True),
    "root-quorum-halt": PilotRecordKindSpec(write_role="tenant:admin", mutable=True),
    "root-source": PilotRecordKindSpec(write_role="tenant:admin"),
    "trust-profile": PilotRecordKindSpec(write_role="tenant:admin", mutable=True),
    "transfer-session": PilotRecordKindSpec(write_role="proof:generate"),
}

SYSTEM_PILOT_RECORD_KINDS: frozenset[str] = frozenset({"idempotency"})
ALL_PILOT_RECORD_KINDS: frozenset[str] = frozenset(PILOT_RECORD_KINDS) | SYSTEM_PILOT_RECORD_KINDS
MUTABLE_PILOT_RECORD_KINDS: frozenset[str] = frozenset(
    kind for kind, spec in PILOT_RECORD_KINDS.items() if spec.mutable
)
WRITE_ROLES: dict[str, Role] = {kind: spec.write_role for kind, spec in PILOT_RECORD_KINDS.items()}
