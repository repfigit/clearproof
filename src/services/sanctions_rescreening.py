"""Continuous sanctions delta re-screening across active tenant enrollments and transfer sessions."""

from __future__ import annotations

from typing import Any

from pydantic import Field

from src.auth.principal import Principal
from src.protocol.canonical import record_digest
from src.protocol.enrollment import EnrollmentConsent
from src.protocol.transfer import Address, OpaqueId, Record
from src.services.enrollment import RevocationRecord
from src.services.transfer_session import StoredTransferSession
from src.storage.database import Database
from src.storage.pilot import PilotStore
from src.storage.pilot_cipher import RecordCipher


class SanctionsRescreenRequest(Record):
    sanctions_addresses: tuple[Address, ...] = Field(min_length=1, max_length=4096)
    sanctions_root: str | None = Field(default=None, min_length=1, max_length=128)
    auto_revoke: bool = False
    reason_code: OpaqueId = "sanctions-rescreen-hit"
    idempotency_key: OpaqueId


class SanctionsRescreeningService:
    """Re-screens active tenant enrollments & pending transfer sessions against raw hex sanctions addresses."""

    def __init__(self, db: Database, cipher: RecordCipher, principal: Principal):
        self._principal = Principal.model_validate(principal)
        self._store = PilotStore(db, cipher, self._principal)

    async def _all_record_ids(self, tx, kind: str) -> list[str]:
        collected: list[str] = []
        cursor: str | None = None
        while True:
            page = await tx.record_ids(kind, after=cursor, limit=256)
            if not page:
                break
            collected.extend(page)
            if len(page) < 256:
                break
            cursor = page[-1]
        return collected

    async def rescreen(self, request: SanctionsRescreenRequest, *, now: int) -> dict[str, Any]:
        self._principal.require("tenant:admin")
        self._principal.require("evidence:decrypt")
        request = SanctionsRescreenRequest.model_validate(request)
        if request.auto_revoke:
            self._principal.require("credential:revoke")
        if type(now) is not int or now < 0:
            raise ValueError("Invalid sanctions rescreening clock")

        # Raw lowercase hex addresses only — never ENS resolution.
        sanctions_set = frozenset(addr.lower() for addr in request.sanctions_addresses)
        list_digest = record_digest("clearproof/sanctions-rescreen-list/v1", sorted(sanctions_set))

        async def persist(tx):
            cred_ids = await self._all_record_ids(tx, "credential")
            scanned_credentials = 0
            hit_credential_ids: list[str] = []
            revoked_credential_ids: list[str] = []

            for cid in cred_ids:
                stored = await tx.get("credential", cid)
                if stored is None:
                    continue
                if await tx.get("revocation", cid) is not None:
                    continue
                consent = EnrollmentConsent.model_validate(stored["consent"])
                cred = consent.credential
                if not cred.issued_at <= now < cred.expires_at:
                    continue
                scanned_credentials += 1
                if cred.subject_wallet.lower() in sanctions_set:
                    hit_credential_ids.append(cid)
                    if request.auto_revoke:
                        self._principal.require_issuer(cred.issuer_did, "credential:revoke")
                        revocation = RevocationRecord(
                            credential_id=cid,
                            credential_commitment=cred.commitment,
                            revoked_by=self._principal.actor_id,
                            revoked_at=now,
                            reason_code=request.reason_code,
                        )
                        await tx.put("revocation", cid, revocation.model_dump(mode="json"))
                        revoked_credential_ids.append(cid)

            session_ids = await self._all_record_ids(tx, "transfer-session")
            scanned_sessions = 0
            hit_session_ids: list[str] = []
            for sid in session_ids:
                raw_sess = await tx.get("transfer-session", sid)
                if raw_sess is None:
                    continue
                session = StoredTransferSession.model_validate(raw_sess)
                if now >= session.transfer.expires_at:
                    continue
                scanned_sessions += 1
                if (
                    session.transfer.originator.wallet.lower() in sanctions_set
                    or session.transfer.beneficiary.wallet.lower() in sanctions_set
                ):
                    hit_session_ids.append(sid)

            report = {
                "schema_version": "clearproof-sanctions-rescreen-v1",
                "tenant_id": self._principal.tenant_id,
                "rescreened_at": now,
                "sanctions_root": request.sanctions_root,
                "sanctions_list_digest": list_digest,
                "scanned_credentials": scanned_credentials,
                "hit_credential_ids": hit_credential_ids,
                "revoked_credential_ids": revoked_credential_ids,
                "scanned_sessions": scanned_sessions,
                "hit_session_ids": hit_session_ids,
                "action_required": bool(hit_credential_ids or hit_session_ids),
            }
            await tx.append_worm_audit(
                event_type="sanctions_rescreen_completed",
                transfer_ref=list_digest,
                occurred_at=now,
                metadata={
                    "sanctions_root": request.sanctions_root,
                    "scanned_credentials": scanned_credentials,
                    "hit_credential_count": len(hit_credential_ids),
                    "revoked_credential_count": len(revoked_credential_ids),
                    "scanned_sessions": scanned_sessions,
                    "hit_session_count": len(hit_session_ids),
                },
            )
            return report

        return await self._store.run_idempotent(
            "update-root",
            request.idempotency_key,
            request.model_dump(mode="json"),
            persist,
        )
