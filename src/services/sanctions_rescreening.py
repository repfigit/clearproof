"""Continuous sanctions delta re-screening across active tenant enrollments and transfer sessions."""

from __future__ import annotations

from typing import Any

from pydantic import Field

from src.auth.principal import Principal
from src.protocol.canonical import canonical_bytes, record_digest
from src.protocol.enrollment import EnrollmentConsent
from src.protocol.transfer import Address, OpaqueId, Record
from src.services.enrollment import RevocationRecord
from src.services.transfer_session import StoredTransferSession
from src.storage.database import Database
from src.storage.pilot import PilotStore, RecordConflict
from src.storage.pilot_cipher import RecordCipher

PAGE_SIZE = 32
PAGE_OPERATION = "sanctions-rescreen-page"


def _list_digest(addresses: list[str]) -> str:
    # Preserve the original commitment for all previously encodable lists.
    if len(addresses) <= 256:
        return record_digest("clearproof/sanctions-rescreen-list/v1", addresses)
    chunks = [
        record_digest("clearproof/sanctions-rescreen-chunk/v1", addresses[i : i + 256])
        for i in range(0, len(addresses), 256)
    ]
    return record_digest("clearproof/sanctions-rescreen-list/v2", chunks)


def _page_key(key: str, page: int) -> str:
    return record_digest("clearproof/sanctions-rescreen-page/v1", [key, page])


class RescreenPageRequired(ValueError):
    """The hit list exceeds the single-record storage budget."""


class SanctionsRescreenRequest(Record):
    sanctions_addresses: tuple[Address, ...] = Field(min_length=1, max_length=4096)
    sanctions_root: str | None = Field(default=None, min_length=1, max_length=128)
    auto_revoke: bool = False
    reason_code: OpaqueId = "sanctions-rescreen-hit"
    idempotency_key: OpaqueId
    page: int | None = Field(default=None, ge=0, le=2**53 - 2, description="Start at zero, then use next_page.")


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
        list_digest = _list_digest(sorted(sanctions_set))
        binding = request.model_dump(mode="json", exclude={"page"})
        if request.page is not None or len(request.sanctions_addresses) > 256:
            # Bind the normalized set without putting an oversized array in a canonical record.
            del binding["sanctions_addresses"]
            binding["sanctions_list_digest"] = list_digest

        async def persist(tx):
            previous = {}
            records = None
            if request.page is None:
                cred_ids = await self._all_record_ids(tx, "credential")
                session_ids = await self._all_record_ids(tx, "transfer-session")
            else:
                if request.page:
                    previous = await self._store.lookup_idempotent_on_tx(
                        tx, PAGE_OPERATION, _page_key(request.idempotency_key, request.page - 1), binding
                    )
                    if not previous or previous["next_page"] != request.page:
                        raise RecordConflict("Missing or terminal rescreen page")
                credentials = await tx.record_ids(
                    "credential", after=previous.get("credential_cursor"), limit=PAGE_SIZE + 1
                )
                sessions = await tx.record_ids(
                    "transfer-session", after=previous.get("session_cursor"), limit=PAGE_SIZE + 1
                )
                cred_ids, session_ids = credentials[:PAGE_SIZE], sessions[:PAGE_SIZE]
                records = await tx.rescreen_records(cred_ids, session_ids)
            scanned_credentials = 0
            hit_credential_ids: list[str] = []
            revoked_credential_ids: list[str] = []

            for cid in cred_ids:
                if records is None:
                    stored = await tx.get("credential", cid)
                    if stored is None:
                        continue
                    revoked = await tx.get("revocation", cid)
                else:
                    stored = records["credential", cid]
                    revoked = records.get(("revocation", cid))
                if revoked is not None:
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
                        if request.page is not None:
                            await tx.append_worm_audit(
                                event_type="credential_revoked",
                                transfer_ref=cid,
                                occurred_at=now,
                                metadata={"reason_code": request.reason_code},
                            )

            scanned_sessions = 0
            hit_session_ids: list[str] = []
            for sid in session_ids:
                raw_sess = (
                    await tx.get("transfer-session", sid) if records is None else records["transfer-session", sid]
                )
                if raw_sess is None:
                    continue
                session = StoredTransferSession.model_validate_json(canonical_bytes(raw_sess))
                if now >= session.transfer.expires_at:
                    continue
                scanned_sessions += 1
                if (
                    session.transfer.originator.wallet.lower() in sanctions_set
                    or session.transfer.beneficiary.wallet.lower() in sanctions_set
                ):
                    hit_session_ids.append(sid)

            if max(len(hit_credential_ids), len(hit_session_ids)) > 256:
                raise RescreenPageRequired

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
            counts = {
                "scanned_credentials": scanned_credentials,
                "hit_credential_count": len(hit_credential_ids),
                "revoked_credential_count": len(revoked_credential_ids),
                "scanned_sessions": scanned_sessions,
                "hit_session_count": len(hit_session_ids),
            }
            if request.page is not None:
                totals = {k: v + previous.get("totals", {}).get(k, 0) for k, v in counts.items()}
                visited = previous.get("visited", 0) + len(cred_ids) + len(session_ids)
                more = max(len(credentials), len(sessions)) > PAGE_SIZE
                status = "in_progress" if more else "completed"
                # A concurrent insert behind either cursor must never produce a clean completion.
                if not more and visited != await tx.rescreen_inventory_count():
                    status = "restart_required"
                report.update(
                    schema_version="clearproof-sanctions-rescreen-page-v1",
                    page=request.page,
                    next_page=request.page + 1 if more else None,
                    status=status,
                    credential_cursor=cred_ids[-1] if cred_ids else previous.get("credential_cursor"),
                    session_cursor=session_ids[-1] if session_ids else previous.get("session_cursor"),
                    visited=visited,
                    totals=totals,
                    action_required=bool(
                        totals["hit_credential_count"] or totals["hit_session_count"] or status != "completed"
                    ),
                )
                if status != "completed":
                    return report
                counts = totals
            await tx.append_worm_audit(
                event_type="sanctions_rescreen_completed",
                transfer_ref=list_digest,
                occurred_at=now,
                metadata={"sanctions_root": request.sanctions_root, **counts},
            )
            return report

        if request.page is not None:
            return await self._store.run_idempotent(
                PAGE_OPERATION, _page_key(request.idempotency_key, request.page), binding, persist
            )

        return await self._store.run_idempotent(
            "update-root",
            request.idempotency_key,
            binding,
            persist,
        )
