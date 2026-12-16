"""Static code inventory. A local experiment never changes the assurance of the pilot."""

from src.prover.generated_signals import PROFILE
from src.sar.hpke_envelope import ENVELOPE_VERSION, SUITE_IDS

HYBRID = "clearproof-experimental-hybrid-v1"
PILOT = PROFILE

INVENTORY = {
    "recipient_and_export_encryption": {"version": ENVELOPE_VERSION, **SUITE_IDS},
    "storage": "AES-256-GCM / HKDF-SHA256, optional external key wrapping",
    "authority_signatures": "Ed25519 (roots, facts, valuation, decisions, audit and bilateral exchange)",
    "wallet_authentication": "Ethereum ECDSA / contract wallets",
    "provider_signatures": "Fireblocks RS512, custody Ed25519 or HMAC-SHA256",
    "proof": "Groth16 BN254, optional BLS12-381 verifier",
    "circuit_commitments": "Poseidon",
    "settlement_dependency": "EVM accounts and chain consensus",
    "external_dependencies": "TLS, KMS and timestamp configuration require deployment review",
}


def assessment() -> dict:
    """This inventory describes the shipped protocol, never an inferred remote deployment."""
    return {
        "schema_version": "clearproof-crypto-assessment-v1",
        "scope": "source-profile",
        "pilot": PILOT,
        "inventory": INVENTORY,
        "hybrid_recipient_required": False,
        "dual_signatures_required": False,
        "end_to_end_post_quantum": False,
        "production_eligible": False,
        "experimental": {
            "profile": HYBRID,
            "status": "isolated-synthetic-only",
            "kem": "ML-KEM-768 + X25519",
            "kdf": "HKDF-SHA256",
            "aead": "AES-256-GCM",
            "signatures_required": ["Ed25519", "ML-DSA-65"],
        },
    }
