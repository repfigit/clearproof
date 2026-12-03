"""Declarative startup bootstrapper for pilot runtimes, bilateral senders, audit signers, and custody webhooks.

Allows operators to run a full Clearproof node from validated JSON environment
configuration with zero custom Python factory glue, while preserving strict
artifact/bundle digest pinning and ``PILOT_*_FACTORY`` compatibility.
"""

from __future__ import annotations

import importlib
import inspect
import json
import os
from collections.abc import Mapping
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import Field

from src.adapters.custody_webhook import (
    CustodyWebhookBinding,
    CustodyWebhookVerifier,
    SignatureScheme,
)
from src.api.routes.custody import CustodyIntegrationRuntime
from src.protocol.bridges.trp_pilot import BilateralPeerAuthority, BilateralPeerTrustStore
from src.protocol.decision_attestation import DecisionAuthority, DecisionSigner
from src.protocol.root_quorum import RootQuorumPolicy
from src.protocol.root_snapshot import RootKind
from src.protocol.transfer import Hex32, OpaqueId, Record
from src.prover.pilot_artifacts import inspect_artifacts, strict_json
from src.prover.pilot_prover import PilotProver
from src.prover.pilot_verifier import PilotPairingVerifier
from src.reconciliation.events import TransferScope
from src.registry.pilot_sanctions import PilotSanctionsTree
from src.services.bilateral_transport import BilateralReceiverConfig, BilateralSenderConfig
from src.services.proving_configuration import FACTORY_REFERENCE
from src.services.trust_profile import OperatorRuntime
from src.storage.pilot import _identifier


class AuditSignerEntry(Record):
    tenant_id: OpaqueId
    ed25519_private_key_hex: str = Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)


class AuditSignersConfig(Record):
    signers: tuple[AuditSignerEntry, ...] = Field(min_length=1, max_length=256)


class CustodyIntegrationSpec(Record):
    integration_id: OpaqueId
    scheme: SignatureScheme
    key_hex: str = Field(pattern=r"^[0-9a-f]{64,256}$", min_length=64, max_length=256)
    max_age_seconds: int = Field(default=300, strict=True, ge=1, le=86400)
    binding: CustodyWebhookBinding


class CustodyIntegrationsConfig(Record):
    integrations: tuple[CustodyIntegrationSpec, ...] = Field(min_length=1, max_length=256)


class DeclarativeBilateralSenderSpec(Record):
    tenant_id: OpaqueId
    sender_did: str = Field(min_length=1, max_length=512)
    signing_key_hex: str = Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)
    source_id: OpaqueId
    scope: TransferScope | None = None
    peers: tuple[BilateralPeerAuthority, ...] = Field(min_length=1, max_length=256)
    timeout_seconds: float = Field(default=15.0, gt=0, le=120)


class RootQuorumPoliciesConfig(Record):
    policies: tuple[RootQuorumPolicy, ...] = Field(min_length=1, max_length=256)


class DeclarativeBilateralSendersConfig(Record):
    senders: tuple[DeclarativeBilateralSenderSpec, ...] = Field(min_length=1, max_length=256)


class DeclarativeRuntimeSpec(Record):
    tenant_id: OpaqueId
    artifacts_dir: str = Field(min_length=1, max_length=512)
    trusted_digest: Hex32
    bundle_path: str = Field(min_length=1, max_length=512)
    bundle_sha256: Hex32
    node_path: str = Field(min_length=1, max_length=512)
    enable_prover: bool = False
    sanctions_tree_path: str | None = Field(default=None, min_length=1, max_length=512)
    decision_authority: DecisionAuthority | None = None
    decision_signing_key_hex: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)


class DeclarativeRuntimesConfig(Record):
    runtimes: tuple[DeclarativeRuntimeSpec, ...] = Field(min_length=1, max_length=256)


def load_audit_checkpoint_signers(env: Mapping[str, str] | None = None) -> dict[str, Ed25519PrivateKey]:
    """Load per-tenant Ed25519 audit checkpoint signing keys from ``PILOT_AUDIT_SIGNERS``."""
    source = os.environ if env is None else env
    raw = source.get("PILOT_AUDIT_SIGNERS", "")
    if not raw:
        return {}
    raw_bytes = raw.encode("utf-8")
    strict_json(raw_bytes, limit=65536)
    parsed = AuditSignersConfig.model_validate_json(raw_bytes)
    signers: dict[str, Ed25519PrivateKey] = {}
    for entry in parsed.signers:
        if entry.tenant_id in signers:
            raise ValueError("Duplicate audit checkpoint signer for tenant")
        signers[entry.tenant_id] = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(entry.ed25519_private_key_hex))
    return signers


def load_custody_integrations(env: Mapping[str, str] | None = None) -> dict[tuple[str, str], CustodyIntegrationRuntime]:
    """Load generic signed custody webhook integrations from ``PILOT_CUSTODY_INTEGRATIONS``."""
    source = os.environ if env is None else env
    raw = source.get("PILOT_CUSTODY_INTEGRATIONS", "")
    if not raw:
        return {}
    raw_bytes = raw.encode("utf-8")
    strict_json(raw_bytes, limit=65536)
    parsed = CustodyIntegrationsConfig.model_validate_json(raw_bytes)
    compiled: dict[tuple[str, str], CustodyIntegrationRuntime] = {}
    for item in parsed.integrations:
        key = (item.binding.scope.tenant_id, item.integration_id)
        if key in compiled:
            raise ValueError("Duplicate custody integration for tenant")
        verifier = CustodyWebhookVerifier(
            scheme=item.scheme,
            key_bytes=bytes.fromhex(item.key_hex),
            max_age_seconds=item.max_age_seconds,
        )
        compiled[key] = CustodyIntegrationRuntime(
            integration_id=item.integration_id,
            verifier=verifier,
            binding=item.binding,
        )
    return compiled


def load_declarative_bilateral_senders(env: Mapping[str, str] | None = None) -> dict[str, BilateralSenderConfig]:
    """Load outbound TRP-v3 bilateral sender configs from ``PILOT_BILATERAL_SENDERS``."""
    source = os.environ if env is None else env
    raw = source.get("PILOT_BILATERAL_SENDERS", "")
    if not raw:
        return {}
    raw_bytes = raw.encode("utf-8")
    strict_json(raw_bytes, limit=65536)
    parsed = DeclarativeBilateralSendersConfig.model_validate_json(raw_bytes)
    senders: dict[str, BilateralSenderConfig] = {}
    for item in parsed.senders:
        if item.tenant_id in senders or (item.scope is not None and item.scope.tenant_id != item.tenant_id):
            raise ValueError("Duplicate or mismatched bilateral sender tenant scope")
        senders[item.tenant_id] = BilateralSenderConfig(
            sender_did=item.sender_did,
            signing_key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(item.signing_key_hex)),
            peer_trust=BilateralPeerTrustStore(list(item.peers)),
            source_id=item.source_id,
            scope=item.scope,
            timeout_seconds=item.timeout_seconds,
        )
    return senders


async def load_bilateral_endpoints(
    db,
    cipher,
    env: Mapping[str, str] | None = None,
) -> tuple[dict[str, BilateralSenderConfig], dict[str, BilateralReceiverConfig]]:
    """Load bilateral senders and receivers from declarative env config and/or ``PILOT_BILATERAL_FACTORY``."""
    source = os.environ if env is None else env
    senders = load_declarative_bilateral_senders(source)
    receivers: dict[str, BilateralReceiverConfig] = {}
    factory = source.get("PILOT_BILATERAL_FACTORY", "")
    if not factory:
        return senders, receivers
    if db is None or not FACTORY_REFERENCE.fullmatch(factory):
        raise RuntimeError("Invalid operator bilateral factory configuration")
    try:
        module, name = factory.split(":")
        loaded = getattr(importlib.import_module(module), name)(db, cipher)
        if inspect.isawaitable(loaded):
            loaded = await loaded
        if not isinstance(loaded, tuple) or len(loaded) != 2:
            raise ValueError("factory must return (senders, receivers)")
        f_senders, f_receivers = loaded
        if type(f_senders) is not dict or type(f_receivers) is not dict:
            raise ValueError("factory mappings must be dicts")
        for tenant_id, cfg in f_senders.items():
            _identifier(tenant_id)
            if type(cfg) is not BilateralSenderConfig or tenant_id in senders:
                raise ValueError("invalid or duplicate sender")
            senders[tenant_id] = cfg
        for did, cfg in f_receivers.items():
            if not isinstance(did, str) or type(cfg) is not BilateralReceiverConfig or did in receivers:
                raise ValueError("invalid or duplicate receiver")
            receivers[did] = cfg
    except Exception:
        raise RuntimeError("Operator bilateral configuration could not be loaded") from None
    return senders, receivers


def load_declarative_runtimes(env: Mapping[str, str] | None = None) -> dict[str, OperatorRuntime]:
    """Load per-tenant ``OperatorRuntime`` objects from ``PILOT_RUNTIME_CONFIG`` JSON."""
    source = os.environ if env is None else env
    raw = source.get("PILOT_RUNTIME_CONFIG", "")
    if not raw:
        return {}
    raw_bytes = raw.encode("utf-8")
    strict_json(raw_bytes, limit=65536)
    parsed = DeclarativeRuntimesConfig.model_validate_json(raw_bytes)
    runtimes: dict[str, OperatorRuntime] = {}
    for spec in parsed.runtimes:
        if spec.tenant_id in runtimes:
            raise ValueError("Duplicate declarative runtime for tenant")
        if (spec.decision_authority is None) != (spec.decision_signing_key_hex is None):
            raise ValueError("decision_authority and decision_signing_key_hex must be provided together")
        root = Path(spec.artifacts_dir)
        bundle = Path(spec.bundle_path)
        node = Path(spec.node_path)
        if spec.enable_prover:
            prover = PilotProver.load(
                root,
                trusted_digest=spec.trusted_digest,
                bundle_path=bundle,
                bundle_sha256=spec.bundle_sha256,
                node=node,
            )
            verifier = prover.verifier
        else:
            artifacts = inspect_artifacts(root, trusted_digest=spec.trusted_digest)
            verifier = PilotPairingVerifier.load(
                artifacts, bundle_path=bundle, bundle_sha256=spec.bundle_sha256, node=node
            )
            prover = None
        sanctions = (
            PilotSanctionsTree.from_artifact(json.loads(Path(spec.sanctions_tree_path).read_text("utf-8")))
            if spec.sanctions_tree_path
            else None
        )
        decision_signer = (
            DecisionSigner(
                authority=spec.decision_authority,
                key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(spec.decision_signing_key_hex)),
            )
            if spec.decision_authority is not None and spec.decision_signing_key_hex is not None
            else None
        )
        runtimes[spec.tenant_id] = OperatorRuntime(
            verifier=verifier,
            prover=prover,
            sanctions=sanctions,
            decision_signer=decision_signer,
        )
    return runtimes


def load_root_quorum_policies(env: Mapping[str, str] | None = None) -> dict[tuple[str, RootKind], RootQuorumPolicy]:
    """Load per-(tenant, root_kind) N-of-M root quorum policies from ``PILOT_ROOT_QUORUM_POLICIES``."""
    source = os.environ if env is None else env
    raw = source.get("PILOT_ROOT_QUORUM_POLICIES", "")
    if not raw:
        return {}
    raw_bytes = raw.encode("utf-8")
    strict_json(raw_bytes, limit=65536)
    parsed = RootQuorumPoliciesConfig.model_validate_json(raw_bytes)
    policies: dict[tuple[str, RootKind], RootQuorumPolicy] = {}
    for policy in parsed.policies:
        key = (policy.tenant_id, policy.kind)
        if key in policies:
            raise ValueError("Duplicate root quorum policy for tenant and kind")
        policies[key] = policy
    return policies
