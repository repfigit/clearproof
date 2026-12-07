"""Prepare private pilot witnesses from the registrar's durable tenant inventories."""

import hashlib
from contextlib import asynccontextmanager

from src.protocol.canonical import record_digest
from src.protocol.credential import digest_limbs
from src.protocol.root_snapshot import RootTrustError
from src.prover.generated_signals import ISSUER_LEAF_DOMAIN_TAG
from src.prover.pilot_compliance import PUBLIC_SIGNALS, compliance_witness
from src.prover.pilot_current import expected_current_signals
from src.registry.pilot_sanctions import PilotSanctionsTree
from src.registry.pilot_tree import ISSUANCE_TREE_DEPTH, ISSUER_TREE_DEPTH, PilotTree
from src.registry.poseidon import poseidon_hash
from src.services.enrollment import enrollment_audience
from src.services.issuance_source import issuance_source_domain, load_issuance_entries
from src.services.proof_inspection import ProofInspectionService
from src.storage.merkle import IncrementalMerkleStore, MerkleIntegrityError


class ProofPreparationService(ProofInspectionService):
    @asynccontextmanager
    async def current_result(self, credential_id: str, signals: list[str], *, now: int):
        """Keep supported current-state writers serialized through result handoff.

        This validates the statement of an already paired backend result; it
        does not independently pair arbitrary proofs or consume authorization.
        """
        for role in ("proof:generate", "policy:read", "evidence:decrypt"):
            self._principal.require(role)
        async with self._store.transaction() as tx:
            credential = await self._load_current_credential(tx, credential_id, now=now)
            expected = expected_current_signals(
                artifacts=self._verifier.artifacts, credential=credential, signals=signals, now=now, **self._inputs
            )
            if tuple(signals) != expected:
                raise RootTrustError("Generated result differs from current statement")
            yield tx

    async def prepare_witness(
        self, credential_id: str, *, secret: str, sanctions_tree: PilotSanctionsTree, now: int
    ) -> dict:
        """Read one consistent snapshot; return private inputs without retaining them.

        The caller owns the holder secret and supplies the sanctions inventory;
        its root must match the independently approved current head. Issuance
        paths come exclusively from retained registrar sources. Generate the
        proof after this method returns, outside the tenant transaction. Current
        authorization must recheck state because roots or revocation can change
        while proving. Never log or persist this return value in plaintext.
        """
        for role in ("proof:generate", "policy:read", "evidence:decrypt"):
            self._principal.require(role)
        async with self._store.transaction() as tx:
            credential = await self._load_current_credential(tx, credential_id, now=now)
            sources = []
            for name, domain in (("issuance", "issuance"), ("issuers", "issuer")):
                snapshot = self._inputs[name].snapshot
                source = await tx.get("root-source", snapshot.source_digest)
                source_domain = (
                    issuance_source_domain(source)
                    if name == "issuance" and source is not None
                    else f"clearproof/{domain}-source/v1"
                )
                if source is None or record_digest(source_domain, source) != snapshot.source_digest:
                    raise RootTrustError("Retained registrar source is missing or inconsistent")
                if any(
                    source.get(key) != value
                    for key, value in {
                        "tenant_id": snapshot.tenant_id,
                        "chain_id": snapshot.chain_id,
                        "registry_address": snapshot.registry_address,
                        "evaluated_at": snapshot.issued_at,
                        "depth": snapshot.tree_depth,
                    }.items()
                ):
                    raise RootTrustError("Retained registrar source scope differs")
                sources.append(source)
            issuance_source, issuer_source = sources
            if issuance_source.get("issuer_did") != credential.issuer_did:
                raise RootTrustError("Retained issuance source issuer differs")
            issuance_entries = await load_issuance_entries(tx, issuance_source)
            if (credential_id, credential.commitment) not in issuance_entries:
                raise RootTrustError("Enrollment is absent from retained issuance inventory")
            issuance_snapshot = self._inputs["issuance"].snapshot
            scope = enrollment_audience(
                tx.tenant_id,
                credential.issuer_did,
                issuance_snapshot.chain_id,
                issuance_snapshot.registry_address,
            )
            merkle = IncrementalMerkleStore(tx, scope, depth=ISSUANCE_TREE_DEPTH)
            try:
                merkle_state = await merkle.read_root()
                if merkle_state is not None and merkle_state.root_hash == issuance_snapshot.root:
                    persisted_leaves = await merkle.read_leaves()
                    if [(leaf.credential_id, leaf.commitment) for leaf in persisted_leaves] == issuance_entries:
                        issuance_root = merkle_state.root_hash
                        issuance_path = await merkle.membership(credential_id)
                    else:
                        raise MerkleIntegrityError("Persisted Merkle leaves differ from retained source")
                else:
                    issuance_tree = PilotTree(issuance_entries, depth=ISSUANCE_TREE_DEPTH)
                    issuance_root = issuance_tree.root
                    issuance_path = issuance_tree.membership(credential_id)
            except (KeyError, MerkleIntegrityError) as exc:
                raise RootTrustError("Persisted Merkle state is inconsistent with retained issuance source") from exc
            issuer_id = hashlib.sha256(credential.issuer_did.encode("ascii")).hexdigest()
            entries = issuer_source["issuers"]
            selected = [entry for entry in entries if entry["entry_id"] == issuer_id]
            if len(selected) != 1 or selected[0] != {
                "issuer_did": credential.issuer_did,
                "entry_id": issuer_id,
                "issuance_snapshot_digest": issuance_snapshot.digest,
                "issuance_root": issuance_root,
            }:
                raise RootTrustError("Retained issuer inventory does not bind the issuance approval")
            issuer_tree = PilotTree(
                [
                    (
                        entry["entry_id"],
                        str(
                            poseidon_hash(
                                [
                                    ISSUER_LEAF_DOMAIN_TAG,
                                    *digest_limbs(entry["issuer_did"]),
                                    int(entry["issuance_root"]),
                                ]
                            )
                        ),
                    )
                    for entry in entries
                ],
                depth=ISSUER_TREE_DEPTH,
            )
            if (issuance_root, issuer_tree.root, sanctions_tree.root) != tuple(
                self._inputs[name].snapshot.root for name in ("issuance", "issuers", "sanctions")
            ):
                raise RootTrustError("Witness inventory roots differ from approved heads")
            witness = compliance_witness(
                self._inputs["transfer"],
                self._context,
                self._inputs["registry"],
                credential,
                secret=secret,
                issuance_path=issuance_path,
                issuer_path=issuer_tree.membership(issuer_id),
                sanctions=sanctions_tree,
                valuation_approval=self._inputs["valuation_approval"],
                valuation_trust=self._inputs["valuation_trust"],
                policy_trust=self._inputs["policy_trust"],
            )
            signals = tuple(witness[name] for name in PUBLIC_SIGNALS)
            expected = expected_current_signals(
                artifacts=self._verifier.artifacts,
                credential=credential,
                signals=list(signals),
                now=now,
                **self._inputs,
            )
            if signals != expected:
                raise RootTrustError("Prepared witness differs from current statement")
            return witness
