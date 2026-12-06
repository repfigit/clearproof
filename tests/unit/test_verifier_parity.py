# SPDX-License-Identifier: Apache-2.0
"""Cross-language verifier parity test suite (Python side).

Consumes ``tests/vectors/parity/verifier_parity.json`` alongside the Node
(``packages/proof/test/verifier-parity.test.ts``) and browser WebCrypto
(``apps/docs/tests/verifier-parity.test.ts``) suites to prevent semantic drift.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import ValidationError

from src.protocol.root_quorum import (
    QuorumAttestedRoot,
    QuorumDisagreementError,
    QuorumError,
    RootQuorumPolicy,
    reconcile_quorum_candidates,
    verify_root_quorum,
)
from src.services.supervisor_export import verify_supervisor_pack

VECTOR_PATH = Path(__file__).resolve().parents[1] / "vectors" / "parity" / "verifier_parity.json"
VECTORS = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))


def test_parity_quorum_policies_strict_majority_and_cap():
    valid_policy = RootQuorumPolicy.model_validate_json(json.dumps(VECTORS["quorum_policies"]["valid_2_of_3"]))
    assert valid_policy.threshold == 2
    assert len(valid_policy.authorities) == 3

    for case in VECTORS["quorum_policies"]["invalid_cases"]:
        with pytest.raises((ValidationError, ValueError)):
            RootQuorumPolicy.model_validate_json(json.dumps(case["policy"]))


def test_parity_quorum_reconciliation_and_expiry_boundaries():
    q = VECTORS["quorum_reconciliation"]
    policy = RootQuorumPolicy.model_validate_json(json.dumps(q["policy"]))
    bundle_a = QuorumAttestedRoot.model_validate_json(json.dumps(q["bundle_a"]))
    bundle_a_alt = QuorumAttestedRoot.model_validate_json(json.dumps(q["bundle_a_alt_expires_at"]))
    bundle_b = QuorumAttestedRoot.model_validate_json(json.dumps(q["bundle_b"]))

    # Half-open validity interval: expires_at - 1 accepted, expires_at rejected
    approved = verify_root_quorum(bundle_a, policy, now=q["valid_now"])
    assert approved.root == "111"
    with pytest.raises(QuorumError):
        verify_root_quorum(bundle_a, policy, now=q["expired_now"])

    # Single bundle reconciles cleanly
    assert reconcile_quorum_candidates((bundle_a,), policy, now=q["valid_now"]).root == "111"

    # Same root with different expires_at (distinct canonical snapshot digest) MUST disagree
    with pytest.raises(QuorumDisagreementError):
        reconcile_quorum_candidates((bundle_a, bundle_a_alt), policy, now=q["valid_now"])

    # Distinct roots MUST disagree
    with pytest.raises(QuorumDisagreementError):
        reconcile_quorum_candidates((bundle_a, bundle_b), policy, now=q["valid_now"])

    # Mixed revision or mixed issuer scope MUST fail as QuorumError (NOT QuorumDisagreementError)
    bundle_rev2 = QuorumAttestedRoot.model_validate_json(json.dumps(q["bundle_a_rev2"]))
    with pytest.raises(QuorumError) as rev_err:
        reconcile_quorum_candidates((bundle_a, bundle_rev2), policy, now=q["valid_now"])
    assert not isinstance(rev_err.value, QuorumDisagreementError)

    iss_policy = RootQuorumPolicy.model_validate_json(json.dumps(q["issuance_policy"]))
    bundle_ia = QuorumAttestedRoot.model_validate_json(json.dumps(q["bundle_issuer_a"]))
    bundle_ib = QuorumAttestedRoot.model_validate_json(json.dumps(q["bundle_issuer_b"]))
    with pytest.raises(QuorumError) as iss_err:
        reconcile_quorum_candidates((bundle_ia, bundle_ib), iss_policy, now=q["valid_now"])
    assert not isinstance(iss_err.value, QuorumDisagreementError)


def test_parity_supervisor_packs():
    s = VECTORS["supervisor_packs"]
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(s["public_key_hex"]))

    ok = verify_supervisor_pack(s["valid_pack"], pub)
    assert ok["valid"] is True and ok["reasons"] == []

    forged = verify_supervisor_pack(s["forged_redacted_pack"], pub)
    assert forged["valid"] is False and "invalid_pack_signature" in forged["reasons"]

    upper = verify_supervisor_pack(s["uppercase_signature_pack"], pub)
    assert upper["valid"] is False and "invalid_pack_signature" in upper["reasons"]


def test_parity_proof_signal_expiry_window():
    p = VECTORS["proof_signals"]
    evaluated_at = int(p["signals"][4])
    proof_expires_at = int(p["signals"][5])
    assert evaluated_at <= p["valid_now"] < proof_expires_at
    assert not (evaluated_at <= p["expired_now"] < proof_expires_at)
