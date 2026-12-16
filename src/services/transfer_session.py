"""Dynamic per-transfer sessions bound to encrypted tenant trust profiles."""

from __future__ import annotations

import base64
from typing import Literal

from pydantic import Field, model_validator

from src.auth.principal import Principal
from src.protocol.canonical import canonical_bytes, record_digest
from src.protocol.information_approval import SignedInformationApproval
from src.protocol.root_snapshot import SignedRootSnapshot
from src.protocol.transfer import OpaqueId, Record, Transfer, VerificationContext
from src.protocol.transfer_information import validate_transfer_information
from src.protocol.valuation_approval import SignedValuationApproval
from src.prover.pilot_roots import CurrentRootPins, verify_pilot_roots
from src.services.authorization_input import SealedAuthorizationInformation
from src.services.proof_inspection import CurrentStatementConfiguration
from src.services.trust_profile import OperatorRuntime, TenantTrustProfile, TrustProfileService
from src.storage.database import Database
from src.storage.pilot import PilotStore, PilotTransaction
from src.storage.pilot_cipher import RecordCipher


class TransferSessionNotFound(LookupError):
    """Requested transfer session does not exist in the authenticated tenant."""


def _decode_canonical_pii(encoded: str) -> bytes:
    try:
        pii = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        raise ValueError("Invalid base64 transfer information") from None
    if base64.b64encode(pii).decode("ascii") != encoded or not 1 <= len(pii) <= 32768:
        raise ValueError("Noncanonical or out-of-bounds transfer information")
    return pii


class CreateTransferSessionRequest(Record):
    session_id: OpaqueId
    profile_id: OpaqueId
    profile_revision: int | None = Field(default=None, strict=True, ge=1, le=2**53 - 1)
    transfer: Transfer
    context: VerificationContext
    valuation_approval: SignedValuationApproval
    root_pins: CurrentRootPins | None = None
    issuance: SignedRootSnapshot | None = None
    issuers: SignedRootSnapshot | None = None
    sanctions: SignedRootSnapshot | None = None
    recipient_key_id: str | None = Field(default=None, min_length=1, max_length=128)
    pii_base64: str | None = Field(default=None, min_length=4, max_length=43692)
    information_approval: SignedInformationApproval | None = None
    idempotency_key: OpaqueId

    @model_validator(mode="after")
    def coherent_inputs(self):
        self.context.check_transfer(self.transfer)
        root_fields = (self.root_pins, self.issuance, self.issuers, self.sanctions)
        if any(f is not None for f in root_fields) and not all(f is not None for f in root_fields):
            raise ValueError("Root overrides must supply root_pins, issuance, issuers and sanctions together")
        auth_fields = (self.recipient_key_id, self.pii_base64, self.information_approval)
        if any(f is not None for f in auth_fields) and not all(f is not None for f in auth_fields):
            raise ValueError(
                "Authorization material must supply recipient_key_id, pii_base64 and information_approval together"
            )
        return self


class TransferSessionReadRequest(Record):
    session_id: OpaqueId


class StoredTransferSession(Record):
    schema_version: Literal["clearproof-transfer-session-v1"] = "clearproof-transfer-session-v1"
    session_id: OpaqueId
    profile_id: OpaqueId
    profile_revision: int = Field(strict=True, ge=1, le=2**53 - 1)
    tenant_id: OpaqueId
    transfer: Transfer
    context: VerificationContext
    valuation_approval: SignedValuationApproval
    root_pins: CurrentRootPins | None = None
    issuance: SignedRootSnapshot | None = None
    issuers: SignedRootSnapshot | None = None
    sanctions: SignedRootSnapshot | None = None
    recipient_key_id: str | None = Field(default=None, min_length=1, max_length=128)
    pii_base64_chunks: tuple[str, ...] | None = None
    information_approval: SignedInformationApproval | None = None

    @property
    def digest(self) -> str:
        return record_digest("clearproof/transfer-session/v1", self.model_dump(mode="json"))

    def metadata(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "session_id": self.session_id,
            "profile_id": self.profile_id,
            "profile_revision": self.profile_revision,
            "tenant_id": self.tenant_id,
            "transfer_id": self.transfer.transfer_id,
            "transfer_digest": self.transfer.digest,
            "context_digest": self.context.digest,
            "has_authorization_input": self.pii_base64_chunks is not None,
            "recipient_key_id": self.recipient_key_id,
            "session_digest": self.digest,
        }


class TransferSessionService:
    def __init__(self, db: Database, cipher: RecordCipher, principal: Principal):
        self._db, self._cipher = db, cipher
        self._principal = Principal.model_validate(principal)
        self._store = PilotStore(db, cipher, self._principal)
        self._profiles = TrustProfileService(db, cipher, self._principal)

    async def create(self, request: CreateTransferSessionRequest, *, now: int) -> dict:
        for role in ("proof:generate", "policy:read", "evidence:decrypt"):
            self._principal.require(role)
        request = CreateTransferSessionRequest.model_validate(request)
        if type(now) is not int or now < 0:
            raise ValueError("Invalid session creation clock")
        if request.transfer.tenant_id != self._principal.tenant_id:
            raise ValueError("Transfer session tenant differs from authenticated principal")

        revision, profile = await self._profiles.read(request.profile_id, revision=request.profile_revision)
        profile.policy_trust().for_transfer(
            request.transfer, request.context, tenant_id=self._principal.tenant_id, now=now
        )
        profile.valuation_trust().verify_for_transfer(
            request.valuation_approval,
            request.transfer,
            profile.asset_registry(),
            tenant_id=self._principal.tenant_id,
            now=now,
        )
        pins = request.root_pins if request.root_pins is not None else profile.root_pins
        issuance = request.issuance if request.issuance is not None else profile.issuance
        issuers = request.issuers if request.issuers is not None else profile.issuers
        sanctions = request.sanctions if request.sanctions is not None else profile.sanctions
        verify_pilot_roots(
            trust=profile.root_trust(),
            pins=pins,
            context=request.context,
            issuance=issuance,
            issuers=issuers,
            sanctions=sanctions,
            now=now,
        )

        pii_chunks: tuple[str, ...] | None = None
        if request.pii_base64 is not None:
            info_trust = profile.information_trust()
            recipient_trust = profile.recipient_trust()
            if info_trust is None or recipient_trust is None:
                raise ValueError("Trust profile lacks information or recipient authorities")
            pii = _decode_canonical_pii(request.pii_base64)
            validate_transfer_information(pii, request.transfer, request.context)
            recipient_trust.select(request.recipient_key_id, request.transfer, request.context, now=now)
            info_trust.verify(
                request.information_approval,
                pii,
                request.transfer,
                request.context,
                credential_id=request.information_approval.approval.credential_id,
                now=now,
            )
            pii_chunks = tuple(request.pii_base64[i : i + 4096] for i in range(0, len(request.pii_base64), 4096))

        stored = StoredTransferSession(
            session_id=request.session_id,
            profile_id=request.profile_id,
            profile_revision=revision,
            tenant_id=self._principal.tenant_id,
            transfer=request.transfer,
            context=request.context,
            valuation_approval=request.valuation_approval,
            root_pins=request.root_pins,
            issuance=request.issuance,
            issuers=request.issuers,
            sanctions=request.sanctions,
            recipient_key_id=request.recipient_key_id,
            pii_base64_chunks=pii_chunks,
            information_approval=request.information_approval,
        )
        fingerprint = {
            "session_id": stored.session_id,
            "session_digest": stored.digest,
        }

        async def apply(tx):
            await tx.put("transfer-session", stored.session_id, stored.model_dump(mode="json"), expected_revision=None)
            return stored.metadata()

        return await self._store.run_idempotent("create-transfer-session", request.idempotency_key, fingerprint, apply)

    async def _read_session(
        self, session_id: str, *, required_roles: tuple[str, ...], conn=None
    ) -> StoredTransferSession:
        for role in required_roles:
            self._principal.require(role)
        if conn is not None:
            tx = PilotTransaction(conn, self._cipher, self._principal)
            try:
                snapshot = await tx.read("transfer-session", session_id)
            finally:
                tx._closed = True
        else:
            snapshot = await self._store.read("transfer-session", session_id)
        if snapshot is None:
            raise TransferSessionNotFound("Transfer session is unavailable")
        session = StoredTransferSession.model_validate_json(canonical_bytes(snapshot.value))
        if session.tenant_id != self._principal.tenant_id or session.session_id != session_id:
            raise ValueError("Stored transfer session scope mismatch")
        return session

    async def read(self, session_id: str) -> StoredTransferSession:
        return await self._read_session(session_id, required_roles=("proof:inspect", "evidence:decrypt"))

    async def _load_statement(
        self, session_id: str, *, required_roles: tuple[str, ...], conn=None
    ) -> tuple[StoredTransferSession, TenantTrustProfile, CurrentStatementConfiguration]:
        session = await self._read_session(session_id, required_roles=required_roles, conn=conn)
        if conn is not None:
            tx = PilotTransaction(conn, self._cipher, self._principal)
            try:
                snapshot = await tx.read("trust-profile", session.profile_id, revision=session.profile_revision)
            finally:
                tx._closed = True
        else:
            snapshot = await self._store.read("trust-profile", session.profile_id, revision=session.profile_revision)
        if snapshot is None:
            raise ValueError("Referenced trust profile revision is unavailable")
        profile = TenantTrustProfile.model_validate_json(canonical_bytes(snapshot.value))
        if profile.tenant_id != self._principal.tenant_id or profile.profile_id != session.profile_id:
            raise ValueError("Stored trust profile scope mismatch")
        config = CurrentStatementConfiguration(
            transfer=session.transfer,
            context=session.context,
            registry=profile.asset_registry(),
            policy_trust=profile.policy_trust(),
            valuation_approval=session.valuation_approval,
            valuation_trust=profile.valuation_trust(),
            root_trust=profile.root_trust(),
            root_pins=session.root_pins if session.root_pins is not None else profile.root_pins,
            issuance=session.issuance if session.issuance is not None else profile.issuance,
            issuers=session.issuers if session.issuers is not None else profile.issuers,
            sanctions=session.sanctions if session.sanctions is not None else profile.sanctions,
        )
        return session, profile, config

    async def resolve_statement(
        self, session_id: str
    ) -> tuple[StoredTransferSession, TenantTrustProfile, CurrentStatementConfiguration]:
        return await self._load_statement(session_id, required_roles=("proof:inspect", "evidence:decrypt"))

    async def resolve_inspection_target(self, session_id: str, runtime: OperatorRuntime):
        from src.services.targets import InspectionTarget

        _, profile, config = await self.resolve_statement(session_id)
        runtime.verifier.artifacts.check_artifact_context(config.context)
        return InspectionTarget(
            configuration=config,
            verifier=runtime.verifier,
            fact_trust=profile.fact_trust(),
        )

    async def resolve_authorization_target(self, session_id: str, runtime: OperatorRuntime):
        from src.services.targets import AuthorizationTarget

        session, profile, config = await self.resolve_statement(session_id)
        runtime.verifier.artifacts.check_artifact_context(config.context)
        fact_trust = profile.fact_trust()
        info_trust = profile.information_trust()
        recipient_trust = profile.recipient_trust()
        if (
            runtime.decision_signer is None
            or fact_trust is None
            or info_trust is None
            or recipient_trust is None
            or session.pii_base64_chunks is None
            or session.information_approval is None
            or session.recipient_key_id is None
        ):
            raise ValueError("Dynamic session or runtime lacks authorization authority")
        pii = _decode_canonical_pii("".join(session.pii_base64_chunks))
        sealed = await self._cipher.run(
            SealedAuthorizationInformation.seal,
            self._cipher,
            tenant_id=self._principal.tenant_id,
            target_id=session.session_id,
            pii=pii,
            approval=session.information_approval,
        )
        return AuthorizationTarget(
            configuration=config,
            verifier=runtime.verifier,
            fact_trust=fact_trust,
            information=sealed,
            information_trust=info_trust,
            decision_signer=runtime.decision_signer,
            recipient_trust=recipient_trust,
            recipient_key_id=session.recipient_key_id,
        )

    async def resolve_proving_target(self, session_id: str, runtime: OperatorRuntime, *, conn=None):
        from src.services.targets import ProvingTarget

        _, _, config = await self._load_statement(
            session_id,
            required_roles=("proof:generate", "policy:read", "evidence:decrypt"),
            conn=conn,
        )
        if runtime.prover is None or runtime.sanctions is None:
            raise ValueError("Operator runtime lacks proving capability")
        runtime.prover.verifier.artifacts.check_artifact_context(config.context)
        if runtime.sanctions.root != config.sanctions.snapshot.root:
            raise ValueError("Operator sanctions tree does not match session snapshot")
        return ProvingTarget(
            configuration=config,
            prover=runtime.prover,
            sanctions=runtime.sanctions,
        )
