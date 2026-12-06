"""Unit tests for Sprint 2 networked HTTP TRP-v3, gRPC TRISA v3, and Ed25519 TAIP-10."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import grpc
import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.config import EventConfig
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.routes import bilateral as bilateral_route
from src.auth.principal import Principal
from src.protocol.bridges import trisa_api_pb2 as pb2
from src.protocol.bridges.grpc_trisa_bridge import (
    SecureEnvelopeBuilder,
    TRISAError,
    TRISAServer,
    _extract_cert_not_after,
)
from src.protocol.bridges.taip10_bridge import TAIP10Bridge
from src.protocol.bridges.trp_pilot import (
    TRP_PILOT_PROFILE,
    BilateralPeerAuthority,
    BilateralPeerTrustStore,
    BilateralProtocolError,
    SignedBilateralRequest,
    SignedBilateralResponse,
    bilateral_key_id,
    build_trp_pilot_payload,
    sign_bilateral_request,
    sign_bilateral_response,
    verify_and_open_bilateral_request,
)
from src.protocol.canonical import record_digest
from src.protocol.decision_attestation import DecisionAuthority, DecisionSigner, DecisionTrustStore
from src.protocol.discovery import DiscoveryClient, DiscoveryUnavailable
from src.protocol.information_approval import InformationTrustStore
from src.reconciliation.events import TransferScope
from src.sar.pilot_envelope import RecipientAuthority, RecipientTrustStore, seal_pilot_envelope
from src.services.bilateral_transport import (
    BilateralReceiverConfig,
    BilateralReceiverService,
    BilateralSenderConfig,
    BilateralSendRequest,
    BilateralTransportError,
    BilateralTransportService,
)
from src.services.event_ingestion import EventAuthority
from src.storage.pilot import RecordConflict
from src.storage.pilot_cipher import RecordIntegrityError
from tests.unit.test_dynamic_runtime import _build_fixture, _cipher


def _make_bilateral_bundle():
    fx = _build_fixture(with_optional_authorities=True, transfer_id="tx-bilat-1")
    transfer = fx["transfer"]
    context = fx["context"]
    now = fx["now"]
    sender_did = "did:web:originator.example"
    recipient_did = transfer.beneficiary.vasp_did

    sender_key = Ed25519PrivateKey.from_private_bytes(bytes([41]) * 32)
    recipient_sign_key = Ed25519PrivateKey.from_private_bytes(bytes([42]) * 32)
    recipient_hpke_priv = X25519PrivateKey.from_private_bytes(bytes([23]) * 32)
    recipient_hpke_pub = recipient_hpke_priv.public_key().public_bytes_raw()

    recipient_auth = RecipientAuthority(
        tenant_id=transfer.tenant_id,
        chain_id=int(context.deployment_chain_id),
        registry_address=context.deployment_address,
        recipient_did=recipient_did,
        public_key=recipient_hpke_pub.hex(),
        not_before=now - 100,
        not_after=now + 3600,
    )
    recipient_trust = RecipientTrustStore([recipient_auth])
    import base64

    pii_bytes = base64.b64decode(fx["pii_b64"])
    proof_digest = "d" * 64
    envelope = seal_pilot_envelope(
        pii_bytes,
        recipient_trust,
        recipient_auth.key_id,
        transfer,
        context,
        proof_digest=proof_digest,
        now=now,
    )
    envelope_digest = record_digest("clearproof/pilot-envelope/v1", envelope)
    info_sig_digest = hashlib.sha256(bytes.fromhex(fx["signed_info"].signature)).hexdigest()
    nullifier_int = 1
    proof_expires_at = min(transfer.expires_at, context.evaluated_at + 300)
    authorization_request = {
        "credential_id": fx["signed_info"].approval.credential_id,
        "proof_digest": proof_digest,
        "signals": [
            "1",
            "1",
            "1",
            str(nullifier_int),
            str(context.evaluated_at),
            str(proof_expires_at),
            context.deployment_chain_id,
            str(int(context.deployment_address, 16)),
        ],
        "fact_ids": [],
        "transfer_digest": transfer.digest,
        "context_digest": context.digest,
        "recipient_key_id": recipient_auth.key_id,
        "information_signature_digest": info_sig_digest,
    }
    proof_id = record_digest(
        "clearproof/authorized-proof/v1", {**authorization_request, "envelope_digest": envelope_digest}
    )
    receipt_body = {
        "schema_version": "clearproof-local-authorization-v1",
        "outcome": "ALLOW",
        "tenant_id": transfer.tenant_id,
        "transfer_digest": transfer.digest,
        "context_digest": context.digest,
        "proof_id": proof_id,
        "proof_profile": "pilot-transfer-v3",
        "nullifier": format(nullifier_int, "064x"),
        "envelope_digest": envelope_digest,
        "recipient_key_id": recipient_auth.key_id,
        "information_signature_digest": info_sig_digest,
        "evidence_id": "e" * 64,
        "authorized_at": now,
        "expires_at": proof_expires_at,
        "execution": "not-requested",
    }
    receipt_id = record_digest("clearproof/local-authorization/v1", receipt_body)
    receipt = {**receipt_body, "receipt_id": receipt_id}

    decision_key = Ed25519PrivateKey.from_private_bytes(bytes([24]) * 32)
    decision_auth = DecisionAuthority(
        tenant_id=transfer.tenant_id,
        chain_id=int(context.deployment_chain_id),
        registry_address=context.deployment_address,
        public_key=decision_key.public_key().public_bytes_raw().hex(),
        not_before=now - 100,
        not_after=now + 3600,
    )
    decision_signer = DecisionSigner(decision_auth, decision_key)
    decision_trust = DecisionTrustStore([decision_auth])
    signed_decision = decision_signer.sign(receipt_body, context)

    record = {
        **authorization_request,
        "transfer": transfer.model_dump(mode="json"),
        "context": context.model_dump(mode="json"),
        "recipient_envelope": envelope,
        "decision_attestation": signed_decision.model_dump(mode="json"),
        "information_approval": fx["signed_info"].model_dump(mode="json"),
    }

    sender_peer = BilateralPeerAuthority(
        peer_did=sender_did,
        public_key=sender_key.public_key().public_bytes_raw().hex(),
        endpoint="http://127.0.0.1:8001/pilot/bilateral/receive",
        not_before=now - 100,
        not_after=now + 3600,
    )
    recipient_peer = BilateralPeerAuthority(
        peer_did=recipient_did,
        public_key=recipient_sign_key.public_key().public_bytes_raw().hex(),
        endpoint="http://127.0.0.1:8002/pilot/bilateral/receive",
        not_before=now - 100,
        not_after=now + 3600,
    )

    return {
        "fx": fx,
        "transfer": transfer,
        "context": context,
        "now": now,
        "sender_did": sender_did,
        "recipient_did": recipient_did,
        "sender_key": sender_key,
        "recipient_sign_key": recipient_sign_key,
        "recipient_hpke_priv": recipient_hpke_priv.private_bytes_raw(),
        "recipient_hpke_pub": recipient_hpke_pub,
        "recipient_key_id": recipient_auth.key_id,
        "recipient_trust": recipient_trust,
        "decision_signer": decision_signer,
        "decision_trust": decision_trust,
        "information_trust": InformationTrustStore(list(fx["profile"].information_authorities)),
        "record": record,
        "receipt": receipt,
        "receipt_id": receipt_id,
        "sender_peer": sender_peer,
        "recipient_peer": recipient_peer,
        "sender_trust": BilateralPeerTrustStore([recipient_peer]),
        "receiver_trust": BilateralPeerTrustStore([sender_peer]),
    }


# ---------------------------------------------------------------------------
# trp_pilot.py protocol unit tests
# ---------------------------------------------------------------------------


def test_trp_pilot_peer_trust_and_validation():
    b = _make_bilateral_bundle()
    now = b["now"]
    assert len(bilateral_key_id(b["sender_key"].public_key().public_bytes_raw())) == 64

    # Invalid endpoints, intervals, DIDs
    with pytest.raises(ValueError, match="Bilateral endpoint"):
        BilateralPeerAuthority(
            peer_did=b["sender_did"],
            public_key=b["sender_peer"].public_key,
            endpoint="http://remote.example/receive",
            not_before=now - 10,
            not_after=now + 100,
        )
    with pytest.raises(ValueError, match="Invalid bilateral peer"):
        BilateralPeerAuthority(
            peer_did=b["sender_did"],
            public_key=b["sender_peer"].public_key,
            endpoint="https://peer.example/receive",
            not_before=now + 100,
            not_after=now,
        )

    with pytest.raises(ValueError, match="1–256"):
        BilateralPeerTrustStore([])
    with pytest.raises(ValueError, match="Duplicate"):
        BilateralPeerTrustStore([b["sender_peer"], b["sender_peer"]])

    store = b["receiver_trust"]
    assert store.lookup_peer(b["sender_did"], now=now).peer_did == b["sender_did"]
    with pytest.raises(BilateralProtocolError, match="lookup clock"):
        store.lookup_peer(b["sender_did"], now=-1)
    with pytest.raises(BilateralProtocolError, match="No unique active"):
        store.lookup_peer("did:web:unknown.example", now=now)

    # Bad DID in SignedBilateralRequest & SignedBilateralResponse
    payload = build_trp_pilot_payload(b["record"], b["receipt"])
    req = sign_bilateral_request(
        payload,
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=now,
        signing_key=b["sender_key"],
    )
    with pytest.raises(ValueError, match="canonical sender"):
        SignedBilateralRequest.model_validate({**req.model_dump(mode="json"), "sender_did": "originator.example"})
    resp = sign_bilateral_response(
        request_id=req.request_id,
        receipt_id=b["receipt_id"],
        responder_did=b["recipient_did"],
        sender_did=b["sender_did"],
        responded_at=now,
        outcome="accepted",
        reason="ok",
        signing_key=b["recipient_sign_key"],
    )
    with pytest.raises(ValueError, match="canonical DIDs"):
        SignedBilateralResponse.model_validate({**resp.model_dump(mode="json"), "responder_did": "beneficiary.example"})

    # Request ID mismatch, bad signer, bad signature, response mismatch
    with pytest.raises(BilateralProtocolError, match="request_id"):
        store.verify_request(
            SignedBilateralRequest.model_validate({**req.model_dump(mode="json"), "request_id": "0" * 64}), now=now
        )
    with pytest.raises(BilateralProtocolError, match="Ed25519 signature"):
        store.verify_request(
            SignedBilateralRequest.model_validate({**req.model_dump(mode="json"), "signature": "0" * 128}), now=now
        )
    with pytest.raises(BilateralProtocolError, match="outside active peer"):
        store.verify_request(req, now=now + 999999)
    with pytest.raises(BilateralProtocolError, match="response scope mismatch"):
        b["sender_trust"].verify_response(
            resp,
            expected_request_id="0" * 64,
            expected_receipt_id=b["receipt_id"],
            expected_responder_did=b["recipient_did"],
            now=now,
        )


def test_verify_and_open_bilateral_request_happy_and_tamper_paths():
    b = _make_bilateral_bundle()
    now = b["now"]
    payload = build_trp_pilot_payload(b["record"], b["receipt"])
    req = sign_bilateral_request(
        payload,
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=now,
        signing_key=b["sender_key"],
    )

    kwargs = dict(
        peer_trust=b["receiver_trust"],
        transfer=b["transfer"],
        context=b["context"],
        decision_trust=b["decision_trust"],
        information_trust=b["information_trust"],
        recipient_trust=b["recipient_trust"],
        private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
        expected_recipient_did=b["recipient_did"],
        now=now,
    )
    verified = verify_and_open_bilateral_request(req, **kwargs)
    assert verified["receipt_id"] == b["receipt_id"]
    assert verified["sender_did"] == b["sender_did"]
    assert "Originator Corp" not in json.dumps(verified)

    # Recipient DID mismatch
    with pytest.raises(BilateralProtocolError, match="recipient DID mismatch"):
        verify_and_open_bilateral_request(req, **{**kwargs, "expected_recipient_did": "did:web:other.example"})

    # Unsupported payload profile
    bad_payload = {**payload, "profile": "wrong-profile"}
    bad_req = sign_bilateral_request(
        bad_payload,
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=now,
        signing_key=b["sender_key"],
    )
    with pytest.raises(BilateralProtocolError, match="Unsupported bilateral payload"):
        verify_and_open_bilateral_request(bad_req, **kwargs)

    # Expired / mismatched receipt
    bad_receipt_payload = {**payload, "receipt_id": "0" * 64}
    bad_receipt_req = sign_bilateral_request(
        bad_receipt_payload,
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=now,
        signing_key=b["sender_key"],
    )
    with pytest.raises(BilateralProtocolError, match="receipt is invalid"):
        verify_and_open_bilateral_request(bad_receipt_req, **kwargs)

    # Envelope binding mismatch
    tampered_env = {**payload["envelope"], "binding": {**payload["envelope"]["binding"], "sealed_at": now + 1}}
    tampered_env_req = sign_bilateral_request(
        {**payload, "envelope": tampered_env},
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=now,
        signing_key=b["sender_key"],
    )
    with pytest.raises(BilateralProtocolError, match="envelope binding mismatch"):
        verify_and_open_bilateral_request(tampered_env_req, **kwargs)

    # Missing private decryption key
    with pytest.raises(BilateralProtocolError, match="decryption key is unavailable"):
        verify_and_open_bilateral_request(req, **{**kwargs, "private_keys": {}})

    # Wrong decryption key -> caught as evidence validation failed
    wrong_priv = X25519PrivateKey.from_private_bytes(bytes([99]) * 32).private_bytes_raw()
    with pytest.raises(BilateralProtocolError, match="evidence validation failed"):
        verify_and_open_bilateral_request(req, **{**kwargs, "private_keys": {b["recipient_key_id"]: wrong_priv}})

    # Information approval signature digest mismatch
    bad_info_payload = {
        **payload,
        "information_approval": {**payload["information_approval"], "signature": "f" * 128},
    }
    bad_info_req = sign_bilateral_request(
        bad_info_payload,
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=now,
        signing_key=b["sender_key"],
    )
    with pytest.raises(BilateralProtocolError, match="information approval digest mismatch"):
        verify_and_open_bilateral_request(bad_info_req, **kwargs)


# ---------------------------------------------------------------------------
# Networked two-VASP HTTP TRP-v3 transport & routes tests
# ---------------------------------------------------------------------------


def _make_fake_events(principal: Principal, store_records: dict):
    from contextlib import asynccontextmanager

    from src.storage.pilot import RecordSnapshot

    revs: dict[tuple[str, str], tuple[int, dict]] = {k: (1, v) for k, v in store_records.items()}

    class _FakeTx:
        _conn = SimpleNamespace()

        async def read(self, kind: str, record_id: str):
            item = revs.get((kind, record_id))
            return RecordSnapshot(item[0], item[1]) if item is not None else None

        async def put(self, kind: str, record_id: str, value: dict, *, expected_revision: int | None = None):
            cur = revs.get((kind, record_id))
            rev = (cur[0] if cur else 0) + 1
            revs[(kind, record_id)] = (rev, value)
            store_records[(kind, record_id)] = value
            return rev

    @asynccontextmanager
    async def _tx():
        yield _FakeTx()

    store = SimpleNamespace(
        get=AsyncMock(side_effect=lambda k, rid: store_records.get((k, rid))),
        transaction=_tx,
    )
    ingest_tx = AsyncMock(return_value={"event_id": "1" * 64})
    events = SimpleNamespace(
        principal=principal,
        store=store,
        require_authority=MagicMock(),
        _prepare_ingestion=MagicMock(return_value=("ev", ["e1"])),
        _ingest_transaction=ingest_tx,
        _ingest_with_evidence=AsyncMock(return_value={"event_id": "1" * 64}),
    )
    return events


async def test_two_vasp_networked_http_transport_and_routes(monkeypatch):
    b = _make_bilateral_bundle()
    now = b["now"]
    monkeypatch.setattr(bilateral_route, "bilateral_time", lambda: now)

    # Build Beneficiary VASP-B FastAPI app
    b_events = _make_fake_events(
        Principal(tenant_id="vasp-b", actor_id="b-recv", roles=("events:ingest", "evidence:decrypt")), {}
    )
    receiver_cfg = BilateralReceiverConfig(
        recipient_did=b["recipient_did"],
        signing_key=b["recipient_sign_key"],
        peer_trust=b["receiver_trust"],
        transfer=b["transfer"],
        context=b["context"],
        decision_trust=b["decision_trust"],
        information_trust=b["information_trust"],
        recipient_trust=b["recipient_trust"],
        private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
        source_id="bilat-in",
        events=b_events,
    )
    app_b = FastAPI()
    app_b.state.bilateral_receivers = {b["recipient_did"]: receiver_cfg}
    app_b.dependency_overrides[bilateral_route.pilot_bilateral_receive_limiter] = lambda: None
    app_b.include_router(bilateral_route.router)

    # Originator VASP-A delivers over real httpx.ASGITransport directly into VASP-B
    a_principal = Principal(
        tenant_id=b["transfer"].tenant_id,
        actor_id="a-sender",
        roles=("events:ingest", "evidence:decrypt"),
    )
    a_store_records = {
        ("receipt", b["receipt_id"]): {k: v for k, v in b["receipt"].items() if k != "receipt_id"},
        ("proof", b["receipt"]["proof_id"]): b["record"],
    }
    a_events = _make_fake_events(a_principal, a_store_records)
    scope = TransferScope(
        tenant_id=b["transfer"].tenant_id,
        transfer_id=b["transfer"].transfer_id,
        chain_id=b["context"].deployment_chain_id,
        registry_address=b["context"].deployment_address,
    )
    discovery = MagicMock(spec=DiscoveryClient)
    discovery.resolve_hpke_public_key = AsyncMock(return_value=b["recipient_hpke_pub"])

    sender_cfg = BilateralSenderConfig(
        sender_did=b["sender_did"],
        signing_key=b["sender_key"],
        peer_trust=b["sender_trust"],
        source_id="bilat-out",
        scope=scope,
        discovery_client=discovery,
        http_transport=httpx.ASGITransport(app=app_b),
    )

    svc = BilateralTransportService(a_events, sender_cfg)
    result = await svc.send(
        BilateralSendRequest(
            receipt_id=b["receipt_id"],
            delivery_id="deliv-1",
            source_sequence=1,
            recipient_did=b["recipient_did"],
        ),
        now=now,
    )
    assert result["outcome"] == "accepted"
    assert result["source_authenticity"] == "signed-bilateral-trp-v3"
    assert a_events._ingest_transaction.await_count == 1
    assert b_events._ingest_transaction.await_count == 1

    # Custom disposition policy on receiver ("information-requested", no events store)
    req_payload = build_trp_pilot_payload(b["record"], b["receipt"])
    signed_req = sign_bilateral_request(
        req_payload,
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=now,
        signing_key=b["sender_key"],
    )
    custom_recv = BilateralReceiverService(
        BilateralReceiverConfig(
            **{
                **receiver_cfg.__dict__,
                "disposition_policy": lambda _: ("information-requested", "need-dob"),
                "events": None,
            }
        )
    )
    custom_resp = await custom_recv.receive(signed_req, now=now)
    assert custom_resp.outcome == "information-requested" and custom_resp.reason == "need-dob"

    # Constructor validation errors
    with pytest.raises(ValueError, match="differs from authenticated tenant"):
        BilateralTransportService(b_events, sender_cfg)
    with pytest.raises(ValueError, match="canonical"):
        BilateralTransportService(
            a_events, BilateralSenderConfig(**{**sender_cfg.__dict__, "sender_did": "originator.example"})
        )
    with pytest.raises(ValueError, match="canonical"):
        BilateralReceiverService(
            BilateralReceiverConfig(**{**receiver_cfg.__dict__, "recipient_did": "beneficiary.example"})
        )

    # Send failure branches: bad clock, missing receipt, missing proof, discovery error, key mismatch
    send_req = BilateralSendRequest(
        receipt_id=b["receipt_id"], delivery_id="deliv-2", source_sequence=2, recipient_did=b["recipient_did"]
    )
    with pytest.raises(ValueError, match="delivery clock"):
        await svc.send(send_req, now=-1)

    empty_events = _make_fake_events(a_principal, {})
    with pytest.raises(BilateralProtocolError, match="receipt is unavailable"):
        await BilateralTransportService(empty_events, sender_cfg).send(send_req, now=now)

    no_proof_events = _make_fake_events(
        a_principal, {("receipt", b["receipt_id"]): a_store_records[("receipt", b["receipt_id"])]}
    )
    with pytest.raises(BilateralProtocolError, match="proof evidence is unavailable"):
        await BilateralTransportService(no_proof_events, sender_cfg).send(send_req, now=now)

    discovery.resolve_hpke_public_key = AsyncMock(side_effect=DiscoveryUnavailable("offline"))
    with pytest.raises(BilateralTransportError, match="discovery failed"):
        await svc.send(send_req, now=now)

    discovery.resolve_hpke_public_key = AsyncMock(return_value=bytes([7]) * 32)
    with pytest.raises(BilateralProtocolError, match="does not match authorized envelope"):
        await svc.send(send_req, now=now)

    # HTTP error, non-200 status, and invalid response JSON branches
    no_disc_cfg = BilateralSenderConfig(**{**sender_cfg.__dict__, "discovery_client": None})

    def _fail_transport(req):
        raise httpx.ConnectError("down")

    with pytest.raises(BilateralTransportError, match="HTTP delivery failed"):
        await BilateralTransportService(
            a_events,
            BilateralSenderConfig(**{**no_disc_cfg.__dict__, "http_transport": httpx.MockTransport(_fail_transport)}),
        ).send(send_req, now=now)

    with pytest.raises(BilateralTransportError, match="HTTP 500"):
        await BilateralTransportService(
            a_events,
            BilateralSenderConfig(
                **{
                    **no_disc_cfg.__dict__,
                    "http_transport": httpx.MockTransport(lambda r: httpx.Response(500, text="err")),
                }
            ),
        ).send(send_req, now=now)

    with pytest.raises(BilateralProtocolError, match="Invalid bilateral counterparty response"):
        await BilateralTransportService(
            a_events,
            BilateralSenderConfig(
                **{
                    **no_disc_cfg.__dict__,
                    "http_transport": httpx.MockTransport(lambda r: httpx.Response(200, content=b"{bad")),
                }
            ),
        ).send(send_req, now=now)


def test_bilateral_route_http_error_mappings(monkeypatch):
    b = _make_bilateral_bundle()
    now = b["now"]
    monkeypatch.setattr(bilateral_route, "bilateral_time", lambda: now)

    a_principal = Principal(
        tenant_id=b["transfer"].tenant_id,
        actor_id="a-sender",
        roles=("events:ingest", "evidence:decrypt"),
    )
    scope = TransferScope(
        tenant_id=b["transfer"].tenant_id,
        transfer_id=b["transfer"].transfer_id,
        chain_id=b["context"].deployment_chain_id,
        registry_address=b["context"].deployment_address,
    )
    sender_cfg = BilateralSenderConfig(
        sender_did=b["sender_did"],
        signing_key=b["sender_key"],
        peer_trust=b["sender_trust"],
        source_id="bilat-out",
        scope=scope,
    )
    receiver_cfg = BilateralReceiverConfig(
        recipient_did=b["recipient_did"],
        signing_key=b["recipient_sign_key"],
        peer_trust=b["receiver_trust"],
        transfer=b["transfer"],
        context=b["context"],
        decision_trust=b["decision_trust"],
        information_trust=b["information_trust"],
        recipient_trust=b["recipient_trust"],
        private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
        source_id="bilat-in",
    )
    authority = EventAuthority(
        tenant_id=b["transfer"].tenant_id,
        chain_id=b["context"].deployment_chain_id,
        registry_address=b["context"].deployment_address,
        source_id="bilat-out",
        actors=("a-sender",),
        dimensions=("counterparty",),
        methods=("bilateral",),
        valid_from=now - 100,
        valid_until=now + 3600,
    )

    app = FastAPI()
    app.state.db = SimpleNamespace(is_ready=True)
    app.state.record_cipher = _cipher()
    app.state.event_config = EventConfig(authorities=(authority,))
    app.state.bilateral_senders = {b["transfer"].tenant_id: sender_cfg}
    app.state.bilateral_receivers = {b["recipient_did"]: receiver_cfg}
    app.dependency_overrides[TenantPrincipalDependency] = lambda: a_principal
    app.dependency_overrides[bilateral_route.pilot_bilateral_limiter] = lambda: None
    app.dependency_overrides[bilateral_route.pilot_bilateral_receive_limiter] = lambda: None
    app.include_router(bilateral_route.router)

    send_body = {
        "receipt_id": b["receipt_id"],
        "delivery_id": "deliv-route-1",
        "source_sequence": 1,
        "recipient_did": b["recipient_did"],
    }
    client = TestClient(app)

    # /send validation & error mappings
    assert client.post("/pilot/bilateral/send?x=1", json=send_body).status_code == 422
    assert client.post("/pilot/bilateral/send", content=b"{").status_code == 422

    with patch.object(BilateralTransportService, "send", new=AsyncMock(return_value={"outcome": "accepted"})):
        assert client.post("/pilot/bilateral/send", json=send_body).status_code == 200
    from src.services.event_ingestion import EventAuthorityError

    with patch.object(BilateralTransportService, "send", side_effect=EventAuthorityError("denied")):
        assert client.post("/pilot/bilateral/send", json=send_body).status_code == 403
    with patch.object(BilateralTransportService, "send", side_effect=RecordConflict("dup")):
        assert client.post("/pilot/bilateral/send", json=send_body).status_code == 409
    with patch.object(BilateralTransportService, "send", side_effect=BilateralProtocolError("bad")):
        assert client.post("/pilot/bilateral/send", json=send_body).status_code == 422
    with patch.object(BilateralTransportService, "send", side_effect=BilateralTransportError("down")):
        assert client.post("/pilot/bilateral/send", json=send_body).status_code == 502

    # Unconfigured sender / DB / event_config / cipher -> 503
    app.state.record_cipher = None
    assert client.post("/pilot/bilateral/send", json=send_body).status_code == 503
    app.state.record_cipher = _cipher()
    app.state.event_config = None
    assert client.post("/pilot/bilateral/send", json=send_body).status_code == 503
    app.state.event_config = EventConfig(authorities=(authority,))
    app.state.db = None
    assert client.post("/pilot/bilateral/send", json=send_body).status_code == 503
    app.state.db = SimpleNamespace(is_ready=True)
    app.state.bilateral_senders = None
    assert client.post("/pilot/bilateral/send", json=send_body).status_code == 503

    # /receive validation & error mappings
    req_payload = build_trp_pilot_payload(b["record"], b["receipt"])
    signed_req = sign_bilateral_request(
        req_payload,
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=now,
        signing_key=b["sender_key"],
    )
    req_json = signed_req.model_dump(mode="json")

    assert client.post("/pilot/bilateral/receive?x=1", json=req_json).status_code == 422
    assert client.post("/pilot/bilateral/receive", content=b"{").status_code == 422
    assert client.post("/pilot/bilateral/receive", json=req_json).status_code == 200

    with patch.object(BilateralReceiverService, "receive", side_effect=RecordConflict("dup")):
        assert client.post("/pilot/bilateral/receive", json=req_json).status_code == 409
    with patch.object(BilateralReceiverService, "receive", side_effect=BilateralProtocolError("bad")):
        assert client.post("/pilot/bilateral/receive", json=req_json).status_code == 422
    with patch.object(BilateralReceiverService, "receive", side_effect=RecordIntegrityError("corrupt")):
        assert client.post("/pilot/bilateral/receive", json=req_json).status_code == 503

    app.state.bilateral_receivers = {}
    assert client.post("/pilot/bilateral/receive", json=req_json).status_code == 404

    monkeypatch.undo()
    assert isinstance(bilateral_route.bilateral_time(), int) and bilateral_route.bilateral_time() > 0


# ---------------------------------------------------------------------------
# gRPC TRISA v3 & TAIP-10 Ed25519 signing tests
# ---------------------------------------------------------------------------


async def test_grpc_trisa_v3_pilot_payload_confirm_address_and_cert_expiry():
    b = _make_bilateral_bundle()
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Generate a real self-signed X.509 cert so _extract_cert_not_after parses not_valid_after_utc
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "beneficiary.example")])
    cert_not_after = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=90)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
        .not_valid_after(cert_not_after)
        .sign(priv, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    assert _extract_cert_not_after(cert_pem) != ""
    assert _extract_cert_not_after(b"not-a-cert") == ""

    builder = SecureEnvelopeBuilder(beneficiary_public_key=pub_der, originator_signing_key=cert_pem)
    assert builder.public_key_signature == hashlib.sha256(pub_der).hexdigest()

    custom_builder = SecureEnvelopeBuilder(
        beneficiary_public_key=pub_der, originator_signing_key=cert_pem, public_key_signature="cert-sig-1"
    )
    assert custom_builder.public_key_signature == "cert-sig-1"

    pilot_payload = build_trp_pilot_payload(b["record"], b["receipt"])
    env = builder.build_pilot_envelope("tx-trisa-v3-1", pilot_payload)
    assert env.sealed is True
    assert env.public_key_signature == hashlib.sha256(pub_der).hexdigest()

    parsed = builder.parse_pilot_payload(env, priv)
    assert parsed["profile"] == TRP_PILOT_PROFILE
    assert parsed["receipt_id"] == b["receipt_id"]

    # Non-v3 payload rejected by parse_pilot_payload
    wrong_env = builder._seal_inner_payload("tx-wrong", json.dumps({"payload_version": "1.0"}).encode())
    with pytest.raises(TRISAError, match="Expected pilot-transfer-v3"):
        builder.parse_pilot_payload(wrong_env, priv)

    # ConfirmAddress with handler vs without handler + KeyExchange not_after from cert and fallback
    async def _confirm(addr: pb2.Address) -> pb2.AddressConfirmation:
        return pb2.AddressConfirmation(
            address=addr,
            controlled_by_entity=True,
        )

    server_with_handler = TRISAServer(
        private_key=priv,
        public_key=pub_der,
        signing_key_data=cert_pem,
        address_confirmation_handler=_confirm,
    )
    ctx = MagicMock()
    ctx.abort = AsyncMock(side_effect=RuntimeError("aborted"))
    conf = await server_with_handler.ConfirmAddress(
        pb2.Address(crypto_address="0x" + "1" * 40, network="ethereum", asset_type="USDC"), ctx
    )
    assert conf.controlled_by_entity is True and conf.address.network == "ethereum"

    key_resp = await server_with_handler.KeyExchange(pb2.SigningKey(), ctx)
    assert key_resp.not_after == _extract_cert_not_after(cert_pem)

    # Fallback not_after when signing_key_data is not an X.509 cert & default UNIMPLEMENTED ConfirmAddress
    server_no_cert = TRISAServer(private_key=priv, public_key=pub_der, signing_key_data=b"raw-key")
    key_resp_fallback = await server_no_cert.KeyExchange(pb2.SigningKey(), ctx)
    assert key_resp_fallback.not_after != ""
    with pytest.raises(RuntimeError, match="aborted"):
        await server_no_cert.ConfirmAddress(pb2.Address(crypto_address="0x" + "1" * 40), ctx)
    ctx.abort.assert_awaited_once_with(grpc.StatusCode.UNIMPLEMENTED, "Address confirmation is not implemented")


def test_taip10_bridge_ed25519_signing_and_pilot_vp():
    b = _make_bilateral_bundle()
    bridge = TAIP10Bridge()
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes([51]) * 32)
    wrong_key = Ed25519PrivateKey.from_private_bytes(bytes([52]) * 32)

    unsigned_vp = bridge.build_pilot_verifiable_presentation(b["receipt"], b["record"], b["sender_did"])
    assert unsigned_vp["proof"]["proofValue"] == ""
    assert TAIP10Bridge.verify_verifiable_presentation_signature(unsigned_vp, signing_key.public_key()) is False

    signed_vp = bridge.build_pilot_verifiable_presentation(
        b["receipt"], b["record"], b["sender_did"], signing_key=signing_key
    )
    assert len(signed_vp["proof"]["proofValue"]) == 128
    assert signed_vp["verifiableCredential"][0]["credentialSubject"]["proof_profile"] == "pilot-transfer-v3"
    assert TAIP10Bridge.verify_verifiable_presentation_signature(signed_vp, signing_key.public_key()) is True
    assert TAIP10Bridge.verify_verifiable_presentation_signature(signed_vp, wrong_key.public_key()) is False
    assert (
        TAIP10Bridge.verify_verifiable_presentation(
            signed_vp,
            signing_key.public_key(),
            receipt=b["receipt"],
            context=b["context"],
            authorization_request=b["record"],
        )
        is True
    )

    # Tampered VP fails verification
    tampered = json.loads(json.dumps(signed_vp))
    tampered["holder"] = "did:web:evil.example"
    assert TAIP10Bridge.verify_verifiable_presentation_signature(tampered, signing_key.public_key()) is False

    # Malformed signature / missing proof block
    bad_hex = json.loads(json.dumps(signed_vp))
    bad_hex["proof"]["proofValue"] = "z" * 128
    assert TAIP10Bridge.verify_verifiable_presentation_signature(bad_hex, signing_key.public_key()) is False
    with pytest.raises(ValueError, match="missing proof block"):
        TAIP10Bridge._signing_bytes({"holder": b["sender_did"]})


@pytest.mark.asyncio
async def test_bilateral_intent_recovery_concurrent_commit_and_atomic_inbound_race():
    from src.protocol.canonical import record_digest
    from src.storage.bilateral_replay import BilateralReplayStore
    from src.storage.pilot import RecordSnapshot

    b = _make_bilateral_bundle()
    now = b["now"]
    a_principal = Principal(
        tenant_id=b["transfer"].tenant_id,
        actor_id="a-sender",
        roles=("events:ingest", "evidence:decrypt"),
    )
    b_principal = Principal(
        tenant_id="vasp-b-tenant",
        actor_id="b-recv",
        roles=("events:ingest", "evidence:decrypt"),
    )
    a_records = {
        ("receipt", b["receipt_id"]): {k: v for k, v in b["receipt"].items() if k != "receipt_id"},
        ("proof", b["receipt"]["proof_id"]): b["record"],
    }
    a_events = _make_fake_events(a_principal, a_records)
    b_events = _make_fake_events(b_principal, {})

    # Receiver atomic claim_on_conn race: first gets (True, None), second hits (False, cached) inside tx
    payload = build_trp_pilot_payload(b["record"], b["receipt"])
    signed_req = sign_bilateral_request(
        payload,
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=now,
        signing_key=b["sender_key"],
    )
    retry_binding = record_digest(
        "clearproof/bilateral-retry-binding/v3",
        {
            "sender_did": b["sender_did"],
            "recipient_did": b["recipient_did"],
            "request_id": signed_req.request_id,
            "receipt_id": b["receipt_id"],
        },
    )
    replay_store = MagicMock(spec=BilateralReplayStore)
    replay_store.get_cached_response = AsyncMock(return_value=None)
    replay_store.claim_on_conn = AsyncMock(return_value=(True, None))
    recv_cfg = BilateralReceiverConfig(
        recipient_did=b["recipient_did"],
        signing_key=b["recipient_sign_key"],
        peer_trust=b["receiver_trust"],
        transfer=b["transfer"],
        context=b["context"],
        decision_trust=b["decision_trust"],
        information_trust=b["information_trust"],
        recipient_trust=b["recipient_trust"],
        private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
        source_id="bilat-in",
        events=b_events,
        replay_store=replay_store,
    )
    recv_svc = BilateralReceiverService(recv_cfg)
    resp1 = await recv_svc.receive(signed_req, now=now)
    assert b_events._ingest_transaction.await_count == 1

    # Concurrent race inside tx: claim_on_conn returns (False, existing) -> returns cached resp without re-ingesting
    replay_store.claim_on_conn = AsyncMock(
        return_value=(
            False,
            {
                "sender_did": b["sender_did"],
                "request_digest": retry_binding,
                "response_json": resp1.canonical_bytes().decode("utf-8"),
            },
        )
    )
    resp2 = await recv_svc.receive(signed_req, now=now)
    assert resp2 == resp1 and b_events._ingest_transaction.await_count == 1

    # Sender concurrent commit: intent turns completed between pre-transport read and commit tx
    scope = TransferScope(
        tenant_id=b["transfer"].tenant_id,
        transfer_id=b["transfer"].transfer_id,
        chain_id=b["context"].deployment_chain_id,
        registry_address=b["context"].deployment_address,
    )
    binding = {
        "delivery_id": "deliv-race",
        "request_id": signed_req.request_id,
        "receipt_id": b["receipt_id"],
        "recipient_did": b["recipient_did"],
        "source_sequence": 1,
    }
    cached_result = {"outcome": "accepted", "request_id": signed_req.request_id}
    tx_reads = [
        None,
        RecordSnapshot(2, {"status": "completed", "binding": binding, "result": cached_result}),
    ]
    from contextlib import asynccontextmanager

    class _RaceTx:
        async def read(self, _kind, _rid):
            return tx_reads.pop(0)

        async def put(self, _kind, _rid, _val, *, expected_revision=None):
            return 1

    @asynccontextmanager
    async def _race_tx():
        yield _RaceTx()

    a_events.store = SimpleNamespace(
        get=AsyncMock(side_effect=lambda k, rid: a_records.get((k, rid))),
        transaction=_race_tx,
    )
    sender_cfg = BilateralSenderConfig(
        sender_did=b["sender_did"],
        signing_key=b["sender_key"],
        peer_trust=b["sender_trust"],
        source_id="bilat-out",
        scope=scope,
        http_transport=httpx.MockTransport(lambda _r: httpx.Response(200, content=resp1.canonical_bytes())),
    )
    res = await BilateralTransportService(a_events, sender_cfg).send(
        BilateralSendRequest(
            receipt_id=b["receipt_id"],
            delivery_id="deliv-race",
            source_sequence=1,
            recipient_did=b["recipient_did"],
        ),
        now=now,
    )
    assert res == cached_result
