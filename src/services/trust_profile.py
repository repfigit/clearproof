"""Tenant-scoped encrypted trust profiles composed with operator-pinned runtimes."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from pydantic import Field, model_validator

from src.auth.principal import Principal
from src.policy.fact_approval import FactAuthority, FactTrustStore
from src.policy.model import PilotPolicy, PolicyTrustStore
from src.protocol.canonical import canonical_bytes, record_digest
from src.protocol.decision_attestation import DecisionSigner
from src.protocol.information_approval import InformationAuthority, InformationTrustStore
from src.protocol.root_snapshot import RootAuthority, RootTrustStore, SignedRootSnapshot
from src.protocol.transfer import AssetDefinition, AssetRegistry, Hex32, OpaqueId, Record
from src.protocol.valuation_approval import ValuationAuthority, ValuationTrustStore
from src.prover.pilot_native_prover import PilotNativeProver
from src.prover.pilot_prover import PilotProver
from src.prover.pilot_roots import CurrentRootPins
from src.prover.pilot_verifier import PilotPairingVerifier
from src.registry.pilot_sanctions import PilotSanctionsTree
from src.sar.pilot_envelope import RecipientAuthority, RecipientTrustStore
from src.storage.database import Database
from src.storage.pilot import PilotStore
from src.storage.pilot_cipher import RecordCipher


class TrustProfileNotFound(LookupError):
    """Requested tenant trust profile or revision does not exist."""


@dataclass(frozen=True, repr=False)
class OperatorRuntime:
    """Operator-owned artifact verifier, prover and signer capabilities for one tenant.

    Installed strictly from operator environment configuration
    (``PILOT_RUNTIME_FACTORY``); request bodies can never select artifact paths,
    runtime executables, sanctions trees or decision signing keys.
    """

    verifier: PilotPairingVerifier
    prover: PilotProver | PilotNativeProver | None = None
    sanctions: PilotSanctionsTree | None = None
    decision_signer: DecisionSigner | None = None


class TenantTrustProfile(Record):
    """Durable per-tenant trust anchors persisted encrypted in PostgreSQL."""

    schema_version: Literal["clearproof-trust-profile-v1"] = "clearproof-trust-profile-v1"
    profile_id: OpaqueId
    tenant_id: OpaqueId
    assets: tuple[AssetDefinition, ...] = Field(min_length=1, max_length=256)
    policies: tuple[PilotPolicy, ...] = Field(min_length=1, max_length=64)
    current_policy_digests: tuple[Hex32, ...] = Field(min_length=1, max_length=64)
    valuation_authorities: tuple[ValuationAuthority, ...] = Field(min_length=1, max_length=64)
    root_authorities: tuple[RootAuthority, ...] = Field(min_length=1, max_length=64)
    fact_authorities: tuple[FactAuthority, ...] = Field(default=(), max_length=64)
    information_authorities: tuple[InformationAuthority, ...] = Field(default=(), max_length=64)
    recipient_authorities: tuple[RecipientAuthority, ...] = Field(default=(), max_length=64)
    root_pins: CurrentRootPins
    issuance: SignedRootSnapshot
    issuers: SignedRootSnapshot
    sanctions: SignedRootSnapshot

    @model_validator(mode="after")
    def coherent_trust(self):
        tenant = self.tenant_id
        if self.root_pins.tenant_id != tenant:
            raise ValueError("Trust profile root pins must match tenant scope")
        for item in (
            *self.policies,
            *self.valuation_authorities,
            *self.root_authorities,
            *self.fact_authorities,
            *self.information_authorities,
            *self.recipient_authorities,
        ):
            if item.tenant_id != tenant:
                raise ValueError("Trust profile authority must match tenant scope")
        AssetRegistry(list(self.assets))
        PolicyTrustStore(list(self.policies), current_digests=self.current_policy_digests)
        ValuationTrustStore(list(self.valuation_authorities))
        RootTrustStore(list(self.root_authorities))
        if self.fact_authorities:
            FactTrustStore(list(self.fact_authorities))
        if self.information_authorities:
            InformationTrustStore(list(self.information_authorities))
        if self.recipient_authorities:
            RecipientTrustStore(list(self.recipient_authorities))
        for signed, expected_kind, expected_digest in (
            (self.issuance, "issuance-root", self.root_pins.issuance_digest),
            (self.issuers, "issuer-root", self.root_pins.issuer_digest),
            (self.sanctions, "sanctions-root", self.root_pins.sanctions_digest),
        ):
            snap = signed.snapshot
            if (
                snap.tenant_id != tenant
                or snap.kind != expected_kind
                or snap.chain_id != self.root_pins.chain_id
                or snap.registry_address != self.root_pins.registry_address
                or snap.digest != expected_digest
            ):
                raise ValueError("Trust profile root snapshots must match root pins")
        return self

    @property
    def digest(self) -> str:
        return record_digest("clearproof/trust-profile/v1", self.model_dump(mode="json"))

    def asset_registry(self) -> AssetRegistry:
        return AssetRegistry(list(self.assets))

    def policy_trust(self) -> PolicyTrustStore:
        return PolicyTrustStore(list(self.policies), current_digests=self.current_policy_digests)

    def valuation_trust(self) -> ValuationTrustStore:
        return ValuationTrustStore(list(self.valuation_authorities))

    def root_trust(self) -> RootTrustStore:
        return RootTrustStore(list(self.root_authorities))

    def fact_trust(self) -> FactTrustStore | None:
        return FactTrustStore(list(self.fact_authorities)) if self.fact_authorities else None

    def information_trust(self) -> InformationTrustStore | None:
        return InformationTrustStore(list(self.information_authorities)) if self.information_authorities else None

    def recipient_trust(self) -> RecipientTrustStore | None:
        return RecipientTrustStore(list(self.recipient_authorities)) if self.recipient_authorities else None


class TrustProfileUpsertRequest(Record):
    profile: TenantTrustProfile
    expected_revision: int | None = Field(default=None, strict=True, ge=1, le=2**53 - 1)


class TrustProfileReadRequest(Record):
    profile_id: OpaqueId
    revision: int | None = Field(default=None, strict=True, ge=1, le=2**53 - 1)


class TrustProfileService:
    def __init__(self, db: Database, cipher: RecordCipher, principal: Principal):
        self._principal = Principal.model_validate(principal)
        self._store = PilotStore(db, cipher, self._principal)

    async def upsert(self, request: TrustProfileUpsertRequest) -> dict:
        self._principal.require("tenant:admin")
        self._principal.require("evidence:decrypt")
        request = TrustProfileUpsertRequest.model_validate(request)
        profile = request.profile
        if profile.tenant_id != self._principal.tenant_id:
            raise ValueError("Trust profile tenant differs from authenticated principal")
        payload = profile.model_dump(mode="json")
        async with self._store.transaction() as tx:
            revision = await tx.put(
                "trust-profile",
                profile.profile_id,
                payload,
                expected_revision=request.expected_revision,
            )
        return {
            "schema_version": "clearproof-trust-profile-receipt-v1",
            "profile_id": profile.profile_id,
            "tenant_id": profile.tenant_id,
            "revision": revision,
            "digest": profile.digest,
        }

    async def read(self, profile_id: str, *, revision: int | None = None) -> tuple[int, TenantTrustProfile]:
        self._principal.require("policy:read")
        self._principal.require("evidence:decrypt")
        snapshot = await self._store.read("trust-profile", profile_id, revision=revision)
        if snapshot is None:
            raise TrustProfileNotFound("Trust profile is unavailable")
        profile = TenantTrustProfile.model_validate_json(canonical_bytes(snapshot.value))
        if profile.tenant_id != self._principal.tenant_id or profile.profile_id != profile_id:
            raise ValueError("Stored trust profile scope mismatch")
        return snapshot.revision, profile
