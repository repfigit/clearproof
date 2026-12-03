"""Unit tests for dynamic trust profiles, transfer sessions, runtime factories and Sprint 1 hygiene."""

from __future__ import annotations

import base64
import json
import sys
import types
from dataclasses import dataclass
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from src.api.config import WalletOwnershipConfig
from src.api.main import create_app
from src.api.routes import authorization as auth_route
from src.api.routes import pilot_proof as pilot_proof_route
from src.api.routes import proof_jobs as proof_jobs_route
from src.api.routes import transfer_sessions as sessions_route
from src.api.routes import trust_profiles as profiles_route
from src.api.routes.health import metrics
from src.api.target_configuration import load_operator_runtimes
from src.auth.principal import Principal, TenantPrincipalDependency
from src.policy.fact_approval import FactAuthority, fact_key_id
from src.protocol.decision_attestation import DecisionAuthority, DecisionSigner
from src.protocol.information_approval import (
    InformationApproval,
    InformationAuthority,
    SignedInformationApproval,
    information_key_id,
)
from src.protocol.transfer import Transfer, VerificationContext
from src.prover.pilot_prover import PilotProver
from src.prover.pilot_verifier import PilotPairingVerifier
from src.prover.snarkjs_prover import SnarkJSProver
from src.registry.pilot_sanctions import PilotSanctionsTree
from src.sar.pilot_envelope import RecipientAuthority
from src.services.proof_jobs import ProofJobService
from src.services.transfer_session import (
    CreateTransferSessionRequest,
    TransferSessionNotFound,
    TransferSessionService,
    _decode_canonical_pii,
)
from src.services.trust_profile import (
    OperatorRuntime,
    TenantTrustProfile,
    TrustProfileNotFound,
    TrustProfileService,
    TrustProfileUpsertRequest,
)
from src.storage.keyring import KeyRing, KeyVersion
from src.storage.pilot import RecordConflict, RecordSnapshot
from src.storage.pilot_cipher import RecordCipher, RecordIntegrityError
from src.storage.proof_jobs import ProofJobError
from tests.unit.test_pilot_compliance import synthetic_case


def _cipher() -> RecordCipher:
    return RecordCipher(KeyRing(KeyVersion("v1", b"k" * 32, 0)))


def _build_fixture(
    *,
    with_optional_authorities: bool = True,
    transfer_id: str = "tx-dynamic-1",
):
    manifest_digest = "a" * 64
    _, _, inputs = synthetic_case(artifact_manifest_digest=manifest_digest, with_trust=True)
    credential = inputs["credential"]
    now = inputs["now"]
    transfer = inputs["transfer"]
    context = inputs["context"]
    transfer_data = transfer.model_dump(mode="json")
    transfer_data["transfer_id"] = transfer_id
    transfer_data["beneficiary"] = {
        "wallet": transfer_data["beneficiary"]["wallet"],
        "kind": "vasp",
        "vasp_did": "did:web:beneficiary.example",
    }
    transfer = Transfer.model_validate(transfer_data)
    context = VerificationContext.model_validate(
        {**context.model_dump(mode="json"), "transfer_digest": transfer.digest}
    )
    policy = inputs["policy_trust"].for_transfer(transfer, context, tenant_id=credential.tenant_id, now=now)
    pins = inputs["root_pins"]

    fact_key = Ed25519PrivateKey.from_private_bytes(bytes([21]) * 32)
    info_key = Ed25519PrivateKey.from_private_bytes(bytes([22]) * 32)
    recipient_key = X25519PrivateKey.from_private_bytes(bytes([23]) * 32)
    decision_key = Ed25519PrivateKey.from_private_bytes(bytes([24]) * 32)

    fact_auth = FactAuthority(
        public_key=fact_key.public_key().public_bytes_raw().hex(),
        tenant_id=credential.tenant_id,
        chain_id=pins.chain_id,
        registry_address=pins.registry_address,
        source_ids=("fact-src",),
        predicates=("applicability_resolved",),
        not_before=now - 100,
        not_after=now + 3600,
        max_lifetime_seconds=3600,
        max_observation_age_seconds=3600,
    )
    info_auth = InformationAuthority(
        public_key=info_key.public_key().public_bytes_raw().hex(),
        tenant_id=credential.tenant_id,
        chain_id=pins.chain_id,
        registry_address=pins.registry_address,
        source_ids=("info-src",),
        not_before=now - 100,
        not_after=now + 3600,
        max_lifetime_seconds=3600,
    )
    recipient_auth = RecipientAuthority(
        tenant_id=credential.tenant_id,
        chain_id=pins.chain_id,
        registry_address=pins.registry_address,
        recipient_did=transfer.beneficiary.vasp_did,
        public_key=recipient_key.public_key().public_bytes_raw().hex(),
        not_before=now - 100,
        not_after=now + 3600,
    )

    profile = TenantTrustProfile(
        profile_id="prof-1",
        tenant_id=credential.tenant_id,
        assets=inputs["registry"].definitions,
        policies=(policy,),
        current_policy_digests=(policy.digest,),
        valuation_authorities=inputs["valuation_trust"]._authorities,
        root_authorities=inputs["root_trust"]._authorities,
        fact_authorities=(fact_auth,) if with_optional_authorities else (),
        information_authorities=(info_auth,) if with_optional_authorities else (),
        recipient_authorities=(recipient_auth,) if with_optional_authorities else (),
        root_pins=pins,
        issuance=inputs["issuance"],
        issuers=inputs["issuers"],
        sanctions=inputs["sanctions"],
    )

    pii_obj = {
        "schema_version": "clearproof-transfer-information-v1",
        "transfer_digest": transfer.digest,
        "context_digest": context.digest,
        "asset_id": transfer.asset_id,
        "amount_base_units": transfer.amount_base_units,
        "originator": {
            "participant": transfer.originator.model_dump(mode="json"),
            "person": {
                "kind": "legal_person",
                "legal_name": "Originator Corp",
                "address": {"lines": ["100 Main St"], "country": "US"},
                "country_of_registration": "US",
            },
        },
        "beneficiary": {
            "participant": transfer.beneficiary.model_dump(mode="json"),
            "person": {
                "kind": "legal_person",
                "legal_name": "Beneficiary Corp",
                "address": {"lines": ["200 Market St"], "country": "US"},
                "country_of_registration": "US",
            },
        },
    }
    pii_bytes = json.dumps(pii_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    pii_b64 = base64.b64encode(pii_bytes).decode("ascii")
    import hashlib

    approval = InformationApproval(
        tenant_id=credential.tenant_id,
        transfer_digest=transfer.digest,
        context_digest=context.digest,
        credential_id="1" * 64,
        payload_digest=hashlib.sha256(pii_bytes).hexdigest(),
        source_id="info-src",
        source_evidence_digest="2" * 64,
        signed_at=now,
        expires_at=transfer.expires_at,
        key_id=information_key_id(info_key.public_key().public_bytes_raw()),
    )
    signed_info = SignedInformationApproval(
        approval=approval,
        signature=info_key.sign(approval.signing_bytes()).hex(),
    )
    decision_authority = DecisionAuthority(
        tenant_id=credential.tenant_id,
        chain_id=pins.chain_id,
        registry_address=pins.registry_address,
        public_key=decision_key.public_key().public_bytes_raw().hex(),
        not_before=now - 100,
        not_after=now + 3600,
    )
    decision_signer = DecisionSigner(decision_authority, decision_key)
    principal = Principal(
        tenant_id=credential.tenant_id,
        actor_id="actor-1",
        roles=(
            "tenant:admin",
            "policy:read",
            "proof:generate",
            "proof:inspect",
            "proof:consume",
            "evidence:decrypt",
        ),
        issuer_dids=(credential.issuer_did,),
    )
    return {
        "profile": profile,
        "transfer": transfer,
        "context": context,
        "valuation_approval": inputs["valuation_approval"],
        "pins": pins,
        "issuance": inputs["issuance"],
        "issuers": inputs["issuers"],
        "sanctions": inputs["sanctions"],
        "pii_b64": pii_b64,
        "signed_info": signed_info,
        "recipient_key_id": recipient_auth.key_id,
        "decision_signer": decision_signer,
        "principal": principal,
        "now": now,
        "fact_key_id": fact_key_id(fact_key.public_key().public_bytes_raw()),
    }


def _fake_verifier(manifest_digest: str = "a" * 64):
    verifier = MagicMock(spec=PilotPairingVerifier)
    verifier.artifacts = SimpleNamespace(
        manifest=SimpleNamespace(digest=manifest_digest, assurance="development-unapproved"),
        check_artifact_context=MagicMock(),
    )
    verifier.bundle = b"fake-bundle"
    return verifier


def _fake_prover(verifier):
    prover = MagicMock(spec=PilotProver)
    prover.verifier = verifier
    prover.runtime_digest = "b" * 64
    return prover


def _fake_sanctions(root: str):
    sanctions = MagicMock(spec=PilotSanctionsTree)
    sanctions.root = root
    sanctions.source_digest = "c" * 64
    return sanctions


@dataclass
class _MemoryPilotStore:
    records: dict = None

    def __post_init__(self):
        self.records = {}

    def _put(self, tenant_id, kind, record_id, value, expected_revision):
        key = (tenant_id, kind, record_id)
        existing = self.records.get(key, [])
        current = len(existing)
        if expected_revision is None:
            if current != 0:
                raise RecordConflict("exists")
        elif current != expected_revision:
            raise RecordConflict("revision")
        existing.append(value)
        self.records[key] = existing
        return len(existing)

    def _read(self, tenant_id, kind, record_id, revision=None):
        existing = self.records.get((tenant_id, kind, record_id))
        if not existing:
            return None
        if revision is None:
            return RecordSnapshot(len(existing), existing[-1])
        if 1 <= revision <= len(existing):
            return RecordSnapshot(revision, existing[revision - 1])
        return None


def _patch_store(monkeypatch, mem: _MemoryPilotStore):
    class FakeTx:
        def __init__(self, principal):
            self._p = principal

        async def put(self, kind, record_id, value, *, expected_revision=None):
            return mem._put(self._p.tenant_id, kind, record_id, value, expected_revision)

        async def read(self, kind, record_id, *, revision=None):
            return mem._read(self._p.tenant_id, kind, record_id, revision=revision)

    class FakeStore:
        def __init__(self, db, cipher, principal):
            self._p = principal
            self.tenant_id = principal.tenant_id
            self._idem = {}

        def transaction(self):
            tx = FakeTx(self._p)

            class _CM:
                async def __aenter__(self):
                    return tx

                async def __aexit__(self, *args):
                    return False

            return _CM()

        async def read(self, kind, record_id, *, revision=None):
            return mem._read(self._p.tenant_id, kind, record_id, revision=revision)

        async def run_idempotent(self, operation, key, request, callback):
            idem_key = (self._p.tenant_id, operation, key)
            if idem_key in mem.records:
                prev_req, prev_res = mem.records[idem_key]
                if prev_req != request:
                    raise RecordConflict("idem")
                return prev_res
            res = await callback(FakeTx(self._p))
            mem.records[idem_key] = (request, res)
            return res

    monkeypatch.setattr("src.services.trust_profile.PilotStore", FakeStore)
    monkeypatch.setattr("src.services.transfer_session.PilotStore", FakeStore)


# ---------------------------------------------------------------------------
# TrustProfile model & service tests
# ---------------------------------------------------------------------------


def test_trust_profile_validation_and_helpers():
    fx = _build_fixture(with_optional_authorities=True)
    profile = fx["profile"]
    assert len(profile.digest) == 64
    assert profile.asset_registry().digest == fx["transfer"].asset_registry_digest
    assert profile.policy_trust() is not None
    assert profile.valuation_trust() is not None
    assert profile.root_trust() is not None
    assert profile.fact_trust() is not None
    assert profile.information_trust() is not None
    assert profile.recipient_trust() is not None

    minimal = _build_fixture(with_optional_authorities=False)["profile"]
    assert minimal.fact_trust() is None
    assert minimal.information_trust() is None
    assert minimal.recipient_trust() is None

    # Root pins tenant mismatch
    bad_pins = profile.root_pins.model_dump(mode="json")
    bad_pins["tenant_id"] = "other-tenant"
    with pytest.raises(ValueError, match="root pins must match tenant"):
        TenantTrustProfile.model_validate_json(json.dumps({**profile.model_dump(mode="json"), "root_pins": bad_pins}))

    # Authority tenant mismatch
    bad_policy = profile.policies[0].model_dump(mode="json")
    bad_policy["tenant_id"] = "other-tenant"
    with pytest.raises(ValueError, match="authority must match tenant"):
        TenantTrustProfile.model_validate_json(
            json.dumps({**profile.model_dump(mode="json"), "policies": [bad_policy]})
        )

    # Snapshot mismatch against root pins
    bad_pins_digest = profile.root_pins.model_dump(mode="json")
    bad_pins_digest["sanctions_digest"] = "f" * 64
    with pytest.raises(ValueError, match="root snapshots must match root pins"):
        TenantTrustProfile.model_validate_json(
            json.dumps({**profile.model_dump(mode="json"), "root_pins": bad_pins_digest})
        )


async def test_trust_profile_service_crud_and_errors(monkeypatch):
    fx = _build_fixture()
    mem = _MemoryPilotStore()
    _patch_store(monkeypatch, mem)

    svc = TrustProfileService(SimpleNamespace(is_ready=True), _cipher(), fx["principal"])
    receipt = await svc.upsert(TrustProfileUpsertRequest(profile=fx["profile"]))
    assert receipt["revision"] == 1
    assert receipt["profile_id"] == "prof-1"

    rev, loaded = await svc.read("prof-1")
    assert rev == 1 and loaded.digest == fx["profile"].digest

    # Update with expected_revision=1
    receipt2 = await svc.upsert(TrustProfileUpsertRequest(profile=fx["profile"], expected_revision=1))
    assert receipt2["revision"] == 2

    # Missing profile
    with pytest.raises(TrustProfileNotFound):
        await svc.read("missing-prof")

    # Tenant mismatch on upsert
    other_principal = Principal(
        tenant_id="other-tenant", actor_id="a", roles=("tenant:admin", "policy:read", "evidence:decrypt")
    )
    other_svc = TrustProfileService(SimpleNamespace(is_ready=True), _cipher(), other_principal)
    with pytest.raises(ValueError, match="differs from authenticated principal"):
        await other_svc.upsert(TrustProfileUpsertRequest(profile=fx["profile"]))

    # Stored scope mismatch corruption
    corrupted = fx["profile"].model_dump(mode="json")
    corrupted["profile_id"] = "different-id"
    mem.records[(fx["principal"].tenant_id, "trust-profile", "prof-corrupt")] = [corrupted]
    with pytest.raises(ValueError, match="scope mismatch"):
        await svc.read("prof-corrupt")


# ---------------------------------------------------------------------------
# TransferSession model & service tests
# ---------------------------------------------------------------------------


def test_decode_canonical_pii_and_request_validation():
    raw = b'{"hello":"world"}'
    b64 = base64.b64encode(raw).decode("ascii")
    assert _decode_canonical_pii(b64) == raw
    with pytest.raises(ValueError, match="Invalid base64"):
        _decode_canonical_pii("%%%not-base64%%%")
    with pytest.raises(ValueError, match="Noncanonical"):
        _decode_canonical_pii("AB==")

    fx = _build_fixture()
    base_req = dict(
        session_id="sess-1",
        profile_id="prof-1",
        transfer=fx["transfer"],
        context=fx["context"],
        valuation_approval=fx["valuation_approval"],
        idempotency_key="idem-1",
    )
    # Partial root override rejected
    with pytest.raises(ValueError, match="Root overrides"):
        CreateTransferSessionRequest(**base_req, root_pins=fx["pins"])
    # Partial auth override rejected
    with pytest.raises(ValueError, match="Authorization material"):
        CreateTransferSessionRequest(**base_req, recipient_key_id=fx["recipient_key_id"])


async def test_transfer_session_service_full_lifecycle_and_errors(monkeypatch):
    fx = _build_fixture(with_optional_authorities=True)
    mem = _MemoryPilotStore()
    _patch_store(monkeypatch, mem)

    db = SimpleNamespace(is_ready=True)
    ciph = _cipher()
    prof_svc = TrustProfileService(db, ciph, fx["principal"])
    await prof_svc.upsert(TrustProfileUpsertRequest(profile=fx["profile"]))

    sess_svc = TransferSessionService(db, ciph, fx["principal"])
    req = CreateTransferSessionRequest(
        session_id="sess-auth",
        profile_id="prof-1",
        transfer=fx["transfer"],
        context=fx["context"],
        valuation_approval=fx["valuation_approval"],
        root_pins=fx["pins"],
        issuance=fx["issuance"],
        issuers=fx["issuers"],
        sanctions=fx["sanctions"],
        recipient_key_id=fx["recipient_key_id"],
        pii_base64=fx["pii_b64"],
        information_approval=fx["signed_info"],
        idempotency_key="idem-auth",
    )
    meta = await sess_svc.create(req, now=fx["now"])
    assert meta["session_id"] == "sess-auth"
    assert meta["has_authorization_input"] is True
    assert "Originator Corp" not in json.dumps(meta)

    # Read session
    stored = await sess_svc.read("sess-auth")
    assert stored.session_id == "sess-auth"

    # Resolve inspection, authorization and proving targets
    verifier = _fake_verifier()
    prover = _fake_prover(verifier)
    sanctions = _fake_sanctions(fx["sanctions"].snapshot.root)
    runtime = OperatorRuntime(
        verifier=verifier,
        prover=prover,
        sanctions=sanctions,
        decision_signer=fx["decision_signer"],
    )
    insp_target = await sess_svc.resolve_inspection_target("sess-auth", runtime)
    assert insp_target.verifier is verifier
    assert insp_target.fact_trust is not None

    auth_target = await sess_svc.resolve_authorization_target("sess-auth", runtime)
    assert auth_target.decision_signer is fx["decision_signer"]
    assert auth_target.recipient_key_id == fx["recipient_key_id"]

    prov_target = await sess_svc.resolve_proving_target("sess-auth", runtime)
    assert prov_target.prover is prover

    # Missing proving capability / mismatched sanctions root
    with pytest.raises(ValueError, match="proving capability"):
        await sess_svc.resolve_proving_target("sess-auth", OperatorRuntime(verifier=verifier))
    with pytest.raises(ValueError, match="sanctions tree"):
        await sess_svc.resolve_proving_target(
            "sess-auth",
            OperatorRuntime(verifier=verifier, prover=prover, sanctions=_fake_sanctions("999")),
        )

    # Missing decision signer on runtime
    with pytest.raises(ValueError, match="authorization authority"):
        await sess_svc.resolve_authorization_target("sess-auth", OperatorRuntime(verifier=verifier))

    # Create session without optional auth material and test profile without optional authorities
    fx_min = _build_fixture(with_optional_authorities=False, transfer_id="tx-min-2")
    min_profile = TenantTrustProfile.model_validate_json(
        json.dumps({**fx_min["profile"].model_dump(mode="json"), "profile_id": "prof-min"})
    )
    await prof_svc.upsert(TrustProfileUpsertRequest(profile=min_profile))
    with pytest.raises(ValueError, match="lacks information or recipient"):
        await sess_svc.create(
            CreateTransferSessionRequest(
                session_id="sess-no-auth-prof",
                profile_id="prof-min",
                transfer=fx_min["transfer"],
                context=fx_min["context"],
                valuation_approval=fx_min["valuation_approval"],
                recipient_key_id=fx_min["recipient_key_id"],
                pii_base64=fx_min["pii_b64"],
                information_approval=fx_min["signed_info"],
                idempotency_key="idem-no-auth-prof",
            ),
            now=fx_min["now"],
        )

    meta_min = await sess_svc.create(
        CreateTransferSessionRequest(
            session_id="sess-min",
            profile_id="prof-min",
            transfer=fx_min["transfer"],
            context=fx_min["context"],
            valuation_approval=fx_min["valuation_approval"],
            idempotency_key="idem-min",
        ),
        now=fx_min["now"],
    )
    assert meta_min["has_authorization_input"] is False
    # Resolve inspection on minimal profile (uses profile's root pins, fact_trust is None)
    insp_min = await sess_svc.resolve_inspection_target("sess-min", runtime)
    assert insp_min.fact_trust is None

    # Invalid clock / wrong tenant / missing session / missing profile revision / corrupted session & profile
    with pytest.raises(ValueError, match="creation clock"):
        await sess_svc.create(req, now=-1)

    other_principal = Principal(
        tenant_id="other-tenant",
        actor_id="a",
        roles=("proof:generate", "policy:read", "proof:inspect", "evidence:decrypt"),
    )
    other_sess_svc = TransferSessionService(db, ciph, other_principal)
    with pytest.raises(ValueError, match="differs from authenticated principal"):
        await other_sess_svc.create(req, now=fx["now"])
    with pytest.raises(TransferSessionNotFound):
        await other_sess_svc.read("sess-auth")

    # Corrupted stored session scope
    bad_sess = stored.model_dump(mode="json")
    bad_sess["session_id"] = "other-id"
    mem.records[(fx["principal"].tenant_id, "transfer-session", "sess-bad")] = [bad_sess]
    with pytest.raises(ValueError, match="session scope mismatch"):
        await sess_svc.read("sess-bad")

    # Referenced trust profile revision missing
    missing_prof_sess = stored.model_dump(mode="json")
    missing_prof_sess["session_id"] = "sess-orphan"
    missing_prof_sess["profile_id"] = "gone-profile"
    mem.records[(fx["principal"].tenant_id, "transfer-session", "sess-orphan")] = [missing_prof_sess]
    with pytest.raises(ValueError, match="trust profile revision is unavailable"):
        await sess_svc.resolve_statement("sess-orphan")

    # Corrupted stored trust profile scope inside resolve_statement
    bad_prof = fx["profile"].model_dump(mode="json")
    bad_prof["profile_id"] = "wrong-prof"
    mem.records[(fx["principal"].tenant_id, "trust-profile", "prof-corrupt")] = [bad_prof]
    corrupt_ref = stored.model_dump(mode="json")
    corrupt_ref["session_id"] = "sess-corrupt-prof"
    corrupt_ref["profile_id"] = "prof-corrupt"
    mem.records[(fx["principal"].tenant_id, "transfer-session", "sess-corrupt-prof")] = [corrupt_ref]
    with pytest.raises(ValueError, match="trust profile scope mismatch"):
        await sess_svc.resolve_statement("sess-corrupt-prof")


# ---------------------------------------------------------------------------
# Operator runtime factory loader tests
# ---------------------------------------------------------------------------


async def test_load_operator_runtimes_valid_and_fail_closed(monkeypatch):
    monkeypatch.delenv("PILOT_RUNTIME_FACTORY", raising=False)
    assert await load_operator_runtimes(None, None) == {}

    monkeypatch.setenv("PILOT_RUNTIME_FACTORY", "bad-ref")
    with pytest.raises(RuntimeError, match="Invalid operator runtime factory"):
        await load_operator_runtimes(SimpleNamespace(), _cipher())

    monkeypatch.setenv("PILOT_RUNTIME_FACTORY", "fake_rt_mod:make")
    with pytest.raises(RuntimeError, match="Invalid operator runtime factory"):
        await load_operator_runtimes(None, _cipher())

    verifier = _fake_verifier()
    prover = _fake_prover(verifier)
    sanctions = _fake_sanctions("123")
    decision_key = Ed25519PrivateKey.from_private_bytes(bytes([31]) * 32)
    signer = DecisionSigner(
        DecisionAuthority(
            tenant_id="tenant-a",
            chain_id=31337,
            registry_address="0x" + "1" * 40,
            public_key=decision_key.public_key().public_bytes_raw().hex(),
            not_before=100,
            not_after=5000,
        ),
        decision_key,
    )
    rt = OperatorRuntime(verifier=verifier, prover=prover, sanctions=sanctions, decision_signer=signer)

    mod = types.ModuleType("fake_rt_mod")
    mod.sync_ok = lambda db, cipher: {"tenant-a": rt}

    async def async_ok(db, cipher):
        return {"tenant-a": rt}

    mod.async_ok = async_ok
    mod.not_dict = lambda db, cipher: []
    mod.bad_tenant = lambda db, cipher: {"BAD TENANT": rt}
    mod.bad_type = lambda db, cipher: {"tenant-a": "not-a-runtime"}
    mod.bad_verifier = lambda db, cipher: {"tenant-a": OperatorRuntime(verifier="bad")}
    mod.bad_prover = lambda db, cipher: {"tenant-a": OperatorRuntime(verifier=verifier, prover="bad")}
    mod.bad_sanctions = lambda db, cipher: {"tenant-a": OperatorRuntime(verifier=verifier, sanctions="bad")}
    mod.bad_signer = lambda db, cipher: {"tenant-a": OperatorRuntime(verifier=verifier, decision_signer="bad")}
    monkeypatch.setitem(sys.modules, "fake_rt_mod", mod)

    monkeypatch.setenv("PILOT_RUNTIME_FACTORY", "fake_rt_mod:sync_ok")
    assert await load_operator_runtimes(SimpleNamespace(), _cipher()) == {"tenant-a": rt}
    monkeypatch.setenv("PILOT_RUNTIME_FACTORY", "fake_rt_mod:async_ok")
    assert await load_operator_runtimes(SimpleNamespace(), _cipher()) == {"tenant-a": rt}

    for attr in ("not_dict", "bad_tenant", "bad_type", "bad_verifier", "bad_prover", "bad_sanctions", "bad_signer"):
        monkeypatch.setenv("PILOT_RUNTIME_FACTORY", f"fake_rt_mod:{attr}")
        with pytest.raises(RuntimeError, match="could not be loaded"):
            await load_operator_runtimes(SimpleNamespace(), _cipher())


# ---------------------------------------------------------------------------
# API routes tests (trust_profiles, transfer_sessions, pilot_proof dynamic fallback)
# ---------------------------------------------------------------------------


def _make_route_app(principal: Principal, db=None, cipher=None, runtimes=None):
    app = FastAPI()
    app.state.db = db
    app.state.record_cipher = cipher
    app.state.pilot_runtimes = runtimes
    app.dependency_overrides[TenantPrincipalDependency] = lambda: principal
    app.dependency_overrides[profiles_route.pilot_profiles_limiter] = lambda: None
    app.dependency_overrides[sessions_route.pilot_sessions_limiter] = lambda: None
    app.dependency_overrides[pilot_proof_route.pilot_proof_limiter] = lambda: None
    app.dependency_overrides[auth_route.pilot_authorization_limiter] = lambda: None
    app.dependency_overrides[proof_jobs_route.pilot_proof_jobs_limiter] = lambda: None
    app.include_router(profiles_route.router)
    app.include_router(sessions_route.router)
    app.include_router(pilot_proof_route.router)
    app.include_router(auth_route.router)
    app.include_router(proof_jobs_route.router)
    return app


def test_trust_profiles_and_sessions_routes(monkeypatch):
    fx = _build_fixture()
    mem = _MemoryPilotStore()
    _patch_store(monkeypatch, mem)
    monkeypatch.setattr(sessions_route, "session_time", lambda: fx["now"])

    db = SimpleNamespace(is_ready=True)
    app = _make_route_app(fx["principal"], db=db, cipher=_cipher())
    client = TestClient(app)

    # Profile upsert + read + conflict + query param + invalid json + missing
    body = {"profile": fx["profile"].model_dump(mode="json")}
    r = client.post("/pilot/profiles", json=body)
    assert r.status_code == 200 and r.json()["revision"] == 1
    assert r.headers["cache-control"] == "no-store"

    # Conflict on duplicate revision=None
    assert client.post("/pilot/profiles", json=body).status_code == 409
    assert client.post("/pilot/profiles?x=1", json=body).status_code == 422
    assert client.post("/pilot/profiles", content=b"not-json").status_code == 422

    # Read profile
    r = client.post("/pilot/profiles/read", json={"profile_id": "prof-1"})
    assert r.status_code == 200 and r.json()["revision"] == 1
    assert client.post("/pilot/profiles/read", json={"profile_id": "missing"}).status_code == 404
    assert client.post("/pilot/profiles/read?x=1", json={"profile_id": "prof-1"}).status_code == 422
    assert client.post("/pilot/profiles/read", content=b"{").status_code == 422

    # Create session + idempotent retry + conflict + read + missing + errors
    sess_body = {
        "session_id": "sess-1",
        "profile_id": "prof-1",
        "transfer": fx["transfer"].model_dump(mode="json"),
        "context": fx["context"].model_dump(mode="json"),
        "valuation_approval": fx["valuation_approval"].model_dump(mode="json"),
        "idempotency_key": "idem-1",
    }
    r = client.post("/pilot/sessions", json=sess_body)
    assert r.status_code == 201 and r.json()["session_id"] == "sess-1"
    assert client.post("/pilot/sessions", json=sess_body).status_code == 201  # idempotent
    # Different session with same idempotency key -> 409
    assert client.post("/pilot/sessions", json={**sess_body, "session_id": "sess-2"}).status_code == 409
    # Unknown profile -> 404
    assert (
        client.post(
            "/pilot/sessions",
            json={**sess_body, "session_id": "sess-3", "profile_id": "missing", "idempotency_key": "i3"},
        ).status_code
        == 404
    )
    assert client.post("/pilot/sessions?x=1", json=sess_body).status_code == 422
    assert client.post("/pilot/sessions", content=b"{").status_code == 422

    # Read session
    r = client.post("/pilot/sessions/read", json={"session_id": "sess-1"})
    assert r.status_code == 200 and r.json()["session_id"] == "sess-1"
    assert client.post("/pilot/sessions/read", json={"session_id": "missing"}).status_code == 404
    assert client.post("/pilot/sessions/read?x=1", json={"session_id": "sess-1"}).status_code == 422
    assert client.post("/pilot/sessions/read", content=b"{").status_code == 422

    # Tenant mismatch ValueError -> 422 on profile upsert and session create
    wrong_p = Principal(
        tenant_id="other-tenant",
        actor_id="a",
        roles=("tenant:admin", "policy:read", "proof:generate", "proof:inspect", "evidence:decrypt"),
    )
    client_other = TestClient(_make_route_app(wrong_p, db=db, cipher=_cipher()))
    assert client_other.post("/pilot/profiles", json=body).status_code == 422
    assert client_other.post("/pilot/sessions", json=sess_body).status_code == 422

    # DB unavailable & cipher unavailable -> 503
    client_nodb = TestClient(_make_route_app(fx["principal"], db=None, cipher=_cipher()))
    assert client_nodb.post("/pilot/profiles", json=body).status_code == 503
    assert client_nodb.post("/pilot/sessions", json=sess_body).status_code == 503
    client_nocipher = TestClient(_make_route_app(fx["principal"], db=db, cipher=None))
    assert client_nocipher.post("/pilot/profiles", json=body).status_code == 503
    assert client_nocipher.post("/pilot/sessions", json=sess_body).status_code == 503

    # RecordIntegrityError mapping -> 503
    with patch.object(TrustProfileService, "upsert", side_effect=RecordIntegrityError("bad")):
        assert client.post("/pilot/profiles", json=body).status_code == 503
    with patch.object(TrustProfileService, "read", side_effect=RecordIntegrityError("bad")):
        assert client.post("/pilot/profiles/read", json={"profile_id": "prof-1"}).status_code == 503
    with patch.object(TransferSessionService, "create", side_effect=RecordIntegrityError("bad")):
        assert client.post("/pilot/sessions", json=sess_body).status_code == 503
    with patch.object(TransferSessionService, "read", side_effect=RecordIntegrityError("bad")):
        assert client.post("/pilot/sessions/read", json={"session_id": "sess-1"}).status_code == 503

    # Verify session_time() real implementation returns positive int
    monkeypatch.undo()
    assert isinstance(sessions_route.session_time(), int) and sessions_route.session_time() > 0


async def test_prepare_inspection_dynamic_session_branches(monkeypatch):
    fx = _build_fixture()
    mem = _MemoryPilotStore()
    _patch_store(monkeypatch, mem)

    db = SimpleNamespace(is_ready=True)
    ciph = _cipher()
    await TrustProfileService(db, ciph, fx["principal"]).upsert(TrustProfileUpsertRequest(profile=fx["profile"]))
    await TransferSessionService(db, ciph, fx["principal"]).create(
        CreateTransferSessionRequest(
            session_id="sess-dyn",
            profile_id="prof-1",
            transfer=fx["transfer"],
            context=fx["context"],
            valuation_approval=fx["valuation_approval"],
            recipient_key_id=fx["recipient_key_id"],
            pii_base64=fx["pii_b64"],
            information_approval=fx["signed_info"],
            idempotency_key="idem-dyn",
        ),
        now=fx["now"],
    )

    verifier = _fake_verifier()
    runtime = OperatorRuntime(verifier=verifier, decision_signer=fx["decision_signer"])
    valid_proof = json.dumps(
        {
            "pi_a": ["1", "2", "1"],
            "pi_b": [["1", "2"], ["3", "4"], ["1", "0"]],
            "pi_c": ["5", "6", "1"],
            "protocol": "groth16",
            "curve": "bn128",
        }
    )

    def _make_req(payload: dict, *, db_obj=db, runtimes=None, targets=None):
        raw = json.dumps(payload).encode("utf-8")

        async def _body():
            return raw

        state = SimpleNamespace(
            db=db_obj,
            record_cipher=ciph,
            pilot_runtimes=runtimes,
            pilot_inspection_targets=targets,
            pilot_authorization_targets=targets,
        )
        return SimpleNamespace(
            app=SimpleNamespace(state=state),
            body=_body,
            headers={"content-length": str(len(raw))},
            stream=lambda: _async_iter([raw]),
        )

    async def _async_iter(chunks):
        for chunk in chunks:
            yield chunk

    base_payload = {
        "target_id": "sess-dyn",
        "credential_id": "cred-1",
        "proof_json": valid_proof,
        "public_signals": ["1"] * 8,
    }

    # Dynamic inspection resolution succeeds
    svc, target, _, _, _ = await pilot_proof_route.prepare_inspection(
        _make_req(base_payload, runtimes={fx["principal"].tenant_id: runtime}),
        fx["principal"],
        pilot_proof_route.InspectionBody,
    )
    assert isinstance(target, pilot_proof_route.InspectionTarget)
    assert svc is not None

    # Dynamic authorization resolution succeeds
    auth_payload = {**base_payload, "fact_ids": [], "idempotency_key": "auth-idem"}
    _, auth_target, _, _, _ = await pilot_proof_route.prepare_inspection(
        _make_req(auth_payload, runtimes={fx["principal"].tenant_id: runtime}),
        fx["principal"],
        auth_route.AuthorizationBody,
        target_attribute="pilot_authorization_targets",
        target_type=auth_route.AuthorizationTarget,
    )
    assert isinstance(auth_target, auth_route.AuthorizationTarget)

    # Dynamic missing session -> 404
    with pytest.raises(HTTPException) as exc:
        await pilot_proof_route.prepare_inspection(
            _make_req({**base_payload, "target_id": "missing"}, runtimes={fx["principal"].tenant_id: runtime}),
            fx["principal"],
            pilot_proof_route.InspectionBody,
        )
    assert exc.value.status_code == 404

    # Invalid runtime object -> 503
    with pytest.raises(HTTPException) as exc:
        await pilot_proof_route.prepare_inspection(
            _make_req(base_payload, runtimes={fx["principal"].tenant_id: "bad-runtime"}),
            fx["principal"],
            pilot_proof_route.InspectionBody,
        )
    assert exc.value.status_code == 503

    # Dynamic runtime present but DB unavailable -> 503
    with pytest.raises(HTTPException) as exc:
        await pilot_proof_route.prepare_inspection(
            _make_req(base_payload, db_obj=None, runtimes={fx["principal"].tenant_id: runtime}),
            fx["principal"],
            pilot_proof_route.InspectionBody,
        )
    assert exc.value.status_code == 503

    # Dynamic runtime lacks decision_signer for authorization -> 503
    with pytest.raises(HTTPException) as exc:
        await pilot_proof_route.prepare_inspection(
            _make_req(auth_payload, runtimes={fx["principal"].tenant_id: OperatorRuntime(verifier=verifier)}),
            fx["principal"],
            auth_route.AuthorizationBody,
            target_attribute="pilot_authorization_targets",
            target_type=auth_route.AuthorizationTarget,
        )
    assert exc.value.status_code == 503


# ---------------------------------------------------------------------------
# ProofJobService dynamic runtime tests & worker serve()
# ---------------------------------------------------------------------------


async def test_proof_job_service_dynamic_runtime_resolution(monkeypatch):
    fx = _build_fixture()
    mem = _MemoryPilotStore()
    _patch_store(monkeypatch, mem)

    db = SimpleNamespace(is_ready=True)
    ciph = _cipher()
    await TrustProfileService(db, ciph, fx["principal"]).upsert(TrustProfileUpsertRequest(profile=fx["profile"]))
    await TransferSessionService(db, ciph, fx["principal"]).create(
        CreateTransferSessionRequest(
            session_id="sess-job",
            profile_id="prof-1",
            transfer=fx["transfer"],
            context=fx["context"],
            valuation_approval=fx["valuation_approval"],
            idempotency_key="idem-job",
        ),
        now=fx["now"],
    )

    verifier = _fake_verifier()
    prover = _fake_prover(verifier)
    sanctions = _fake_sanctions(fx["sanctions"].snapshot.root)
    runtime = OperatorRuntime(verifier=verifier, prover=prover, sanctions=sanctions)

    # Neither targets nor runtimes -> error
    with pytest.raises(ProofJobError, match="proving_configuration_unavailable"):
        ProofJobService(db, ciph, None, runtimes=None)

    svc = ProofJobService(db, ciph, None, runtimes={fx["principal"].tenant_id: runtime})
    with pytest.raises(ProofJobError, match="proving_target_not_found"):
        svc.target(fx["principal"], "missing-static-target")
    resolved = await svc.resolve_target(fx["principal"], "sess-job")
    assert resolved.prover is prover
    assert (await svc.resolve_target(fx["principal"], "sess-job", digest=resolved.digest)).digest == resolved.digest

    with pytest.raises(ProofJobError, match="configuration_changed"):
        await svc.resolve_target(fx["principal"], "sess-job", digest="0" * 64)
    with pytest.raises(ProofJobError, match="proving_target_not_found"):
        await svc.resolve_target(fx["principal"], "missing-session")

    # Tenant absent from runtimes -> proving_target_not_found
    other_p = Principal(tenant_id="other-tenant", actor_id="a", roles=("proof:generate", "evidence:decrypt"))
    with pytest.raises(ProofJobError, match="proving_target_not_found"):
        await svc.resolve_target(other_p, "sess-job")

    # Invalid runtime object -> proving_configuration_unavailable
    bad_rt_svc = ProofJobService(db, ciph, None, runtimes={fx["principal"].tenant_id: "invalid"})
    with pytest.raises(ProofJobError, match="proving_configuration_unavailable"):
        await bad_rt_svc.resolve_target(fx["principal"], "sess-job")

    # Runtime lacks prover -> proving_configuration_unavailable
    no_prover_svc = ProofJobService(
        db, ciph, None, runtimes={fx["principal"].tenant_id: OperatorRuntime(verifier=verifier)}
    )
    with pytest.raises(ProofJobError, match="proving_configuration_unavailable"):
        await no_prover_svc.resolve_target(fx["principal"], "sess-job")


# ---------------------------------------------------------------------------
# Sprint 1 Hygiene: WalletOwnershipConfig.optional_from_env, lifespan, artifacts env, metrics
# ---------------------------------------------------------------------------


def test_wallet_ownership_optional_from_env():
    assert WalletOwnershipConfig.optional_from_env({}) is None
    assert WalletOwnershipConfig.optional_from_env({"PILOT_CHAIN_ID": "  ", "PILOT_REGISTRY_ADDRESS": ""}) is None
    valid = {"PILOT_CHAIN_ID": "31337", "PILOT_REGISTRY_ADDRESS": "0x" + "1" * 40}
    cfg = WalletOwnershipConfig.optional_from_env(valid)
    assert cfg is not None and cfg.chain_id == 31337
    # Partial invalid config still fails closed
    with pytest.raises(ValueError, match="PILOT_REGISTRY_ADDRESS"):
        WalletOwnershipConfig.optional_from_env({"PILOT_CHAIN_ID": "31337"})
    with pytest.raises(ValueError, match="PILOT_CHAIN_ID"):
        WalletOwnershipConfig.optional_from_env({"PILOT_SIWE_DOMAIN": "example.com"})


def test_lifespan_starts_without_wallet_config_and_loads_runtime_factory(monkeypatch):
    monkeypatch.setenv("PII_MASTER_KEY", "a" * 64)
    monkeypatch.setenv("HKDF_SALT", "test-salt-sprint1")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("PILOT_CHAIN_ID", raising=False)
    monkeypatch.delenv("PILOT_REGISTRY_ADDRESS", raising=False)
    monkeypatch.delenv("PILOT_SIWE_DOMAIN", raising=False)
    monkeypatch.delenv("WALLET_OWNERSHIP_DELEGATION_RECHECK_SECONDS", raising=False)
    monkeypatch.delenv("PILOT_RUNTIME_FACTORY", raising=False)

    app = create_app()
    with TestClient(app) as client:
        assert app.state.wallet_ownership_config is None
        assert app.state.pilot_runtimes is None
        assert client.get("/health").status_code == 200

    # Invalid PILOT_RUNTIME_FACTORY stops startup
    monkeypatch.setenv("PILOT_RUNTIME_FACTORY", "bad-ref")
    with pytest.raises(RuntimeError, match="Invalid operator runtime factory"):
        with TestClient(create_app()):
            pass


def test_snarkjs_prover_artifact_env_precedence(monkeypatch):
    monkeypatch.delenv("CIRCUIT_ARTIFACTS_DIR", raising=False)
    monkeypatch.setenv("ZK_ARTIFACTS_DIR", "/tmp/zk-only")
    assert str(SnarkJSProver().vkey_path) == "/tmp/zk-only/verification_key.json"

    monkeypatch.setenv("CIRCUIT_ARTIFACTS_DIR", "/tmp/circuit-preferred")
    assert str(SnarkJSProver().vkey_path) == "/tmp/circuit-preferred/verification_key.json"


def test_metrics_counters_increment_on_legacy_credential_and_proof_routes(monkeypatch):
    # Reset counters for deterministic assertion
    before_issued = metrics.credential_issued_count
    before_revoked = metrics.credential_revoked_count
    before_verified = metrics.proof_verified_count

    monkeypatch.setenv("PII_MASTER_KEY", "a" * 64)
    monkeypatch.setenv("HKDF_SALT", "test-salt-sprint1")
    monkeypatch.setenv("AUTH_MODE", "api-key")
    monkeypatch.setenv("API_KEY", "test-key")
    monkeypatch.setenv("API_KEY_TENANT_ID", "tenant-m")
    monkeypatch.setenv("API_KEY_ACTOR_ID", "actor-m")
    monkeypatch.setenv("API_KEY_ROLES", "credential:issue,credential:revoke,proof:inspect,proof:generate")
    monkeypatch.setenv("API_KEY_ISSUER_DIDS", "did:web:issuer.example.com")

    app = create_app()
    headers = {"X-API-Key": "test-key"}
    with TestClient(app) as client:
        r_issue = client.post(
            "/credential/issue",
            headers=headers,
            json={
                "issuer_did": "did:web:issuer.example.com",
                "subject_wallet": "0x" + "1" * 40,
                "jurisdiction": "US",
                "kyc_tier": "retail",
                "sanctions_clear": True,
            },
        )
        assert r_issue.status_code == 200
        assert metrics.credential_issued_count == before_issued + 1

        cred_id = r_issue.json()["credential_id"]
        r_revoke = client.post("/credential/revoke", headers=headers, json={"credential_id": cred_id})
        assert r_revoke.status_code == 200
        assert metrics.credential_revoked_count == before_revoked + 1

        with patch("src.api.routes.proof._prover.verify", new=AsyncMock(return_value=True)):
            r_verify = client.post(
                "/proof/verify",
                headers=headers,
                json={
                    "proof_id": "p-1",
                    "groth16_proof": {"pi_a": ["1", "2", "1"]},
                    "public_signals": [
                        "1",
                        "0",
                        "10",
                        "20",
                        "1",
                        "100",
                        "21843",
                        "1",
                        "1000",
                        "3000",
                        "10000",
                        "1",
                        "1",
                        "1",
                        "1",
                        "9999999999",
                    ],
                    "originator_vasp_did": "did:web:orig.example.com",
                    "expected_amount_tier": 1,
                    "transfer_timestamp": 1700000000,
                },
            )
            assert r_verify.status_code == 200
            assert metrics.proof_verified_count == before_verified + 1
