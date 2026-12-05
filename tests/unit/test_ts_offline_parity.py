"""Cross-language Python <-> TypeScript offline verifier parity tests."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.protocol.bridges.trp_pilot import (
    sign_bilateral_request,
    sign_bilateral_response,
)
from src.protocol.canonical import canonical_bytes
from src.services.supervisor_export import redact_sar_metadata, sign_supervisor_pack_manifest, verify_supervisor_pack
from src.storage.worm_audit import (
    GENESIS_HASH,
    compute_worm_entry_hash,
    sign_worm_checkpoint,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
PROOF_DIST = REPO_ROOT / "packages" / "proof" / "dist" / "index.js"
CLI_DIST = REPO_ROOT / "packages" / "cli" / "dist" / "index.js"


@pytest.mark.skipif(
    not (PROOF_DIST.exists() and CLI_DIST.exists()),
    reason="Built @clearproof/proof and @clearproof/cli dist bundles are required",
)
def test_python_supervisor_pack_verified_by_ts_sdk_and_cli(tmp_path: Path):
    """A FATF supervisor pack signed in Python verifies identically in @clearproof/proof and clearproof verify-pack."""

    signing_key = Ed25519PrivateKey.generate()
    pub_hex = signing_key.public_key().public_bytes_raw().hex()
    tenant_id = "parity-vasp-a"

    meta1 = {"chain_id": 11155111, "asset": "USDC"}
    h1 = compute_worm_entry_hash(
        tenant_id=tenant_id,
        sequence=1,
        prev_hash=GENESIS_HASH,
        event_type="transfer_authorized",
        actor_id="operator-1",
        transfer_ref="ref-001",
        occurred_at=1760000100,
        metadata=meta1,
    )
    meta2_raw = {"outcome": "accepted", "sar_review_flag": True, "sar_risk_score": 85}
    h2 = compute_worm_entry_hash(
        tenant_id=tenant_id,
        sequence=2,
        prev_hash=h1,
        event_type="bilateral_settled",
        actor_id="operator-1",
        transfer_ref="ref-001",
        occurred_at=1760000110,
        metadata=meta2_raw,
    )
    meta2_clean, removed = redact_sar_metadata(meta2_raw)
    assert removed == 2

    entries = [
        {
            "sequence": 1,
            "entry_id": "e-1",
            "prev_hash": GENESIS_HASH,
            "entry_hash": h1,
            "event_type": "transfer_authorized",
            "actor_id": "operator-1",
            "transfer_ref": "ref-001",
            "occurred_at": 1760000100,
            "metadata": meta1,
            "metadata_redacted": False,
        },
        {
            "sequence": 2,
            "entry_id": "e-2",
            "prev_hash": h1,
            "entry_hash": h2,
            "event_type": "bilateral_settled",
            "actor_id": "operator-1",
            "transfer_ref": "ref-001",
            "occurred_at": 1760000110,
            "metadata": meta2_clean,
            "metadata_redacted": True,
        },
    ]
    csv_text = (
        "sequence,entry_id,event_type,actor_id,transfer_ref,occurred_at,entry_hash\n"
        f"1,e-1,transfer_authorized,operator-1,ref-001,1760000100,{h1}\n"
        f"2,e-2,bilateral_settled,operator-1,ref-001,1760000110,{h2}\n"
    )
    checkpoint = sign_worm_checkpoint(
        tenant_id=tenant_id,
        from_sequence=1,
        to_sequence=2,
        entry_count=2,
        head_hash=h2,
        signed_at=1760000120,
        signing_key=signing_key,
    )
    entries_sha = hashlib.sha256(canonical_bytes(entries)).hexdigest()
    csv_sha = hashlib.sha256(csv_text.encode("utf-8")).hexdigest()
    summary = {
        "framework": "FATF-R15-R16-Supervision-2025",
        "chain_verified": True,
        "entry_count": 2,
        "total_ledger_entries": 2,
        "sar_anti_tipping_off_enforced": True,
        "redacted_field_count": 1,
        "first_occurred_at": 1760000100,
        "last_occurred_at": 1760000110,
    }
    pack = {
        "schema_version": "clearproof-supervisor-evidence-pack-v1",
        "tenant_id": tenant_id,
        "exported_at": 1760000120,
        "checkpoint": checkpoint.model_dump(mode="json"),
        "entries": entries,
        "csv": csv_text,
        "checksums": {
            "entries_sha256": entries_sha,
            "csv_sha256": csv_sha,
        },
        "supervision_summary": summary,
        "pack_signature": sign_supervisor_pack_manifest(
            tenant_id=tenant_id,
            exported_at=1760000120,
            checkpoint=checkpoint,
            entries_sha256=entries_sha,
            csv_sha256=csv_sha,
            supervision_summary=summary,
            signing_key=signing_key,
        ),
    }

    assert verify_supervisor_pack(pack, signing_key.public_key()) == {"valid": True, "reasons": []}

    # A truncated chain with recomputed (unsigned) checksums must not verify against the signed checkpoint.
    truncated = {**pack, "entries": entries[:1]}
    truncated["checksums"] = {
        **pack["checksums"],
        "entries_sha256": hashlib.sha256(canonical_bytes(entries[:1])).hexdigest(),
    }
    truncated_result = verify_supervisor_pack(truncated, signing_key.public_key())
    assert truncated_result["valid"] is False
    assert {"checkpoint_range_mismatch", "head_hash_mismatch", "invalid_pack_signature"} <= set(
        truncated_result["reasons"]
    )

    # Tampering a redacted entry + recomputing checksums must fail pack_signature in both Python and CLI.
    forged_entries = [entries[0], {**entries[1], "actor_id": "forged-actor", "event_type": "forged"}]
    forged = {
        **pack,
        "entries": forged_entries,
        "checksums": {
            **pack["checksums"],
            "entries_sha256": hashlib.sha256(canonical_bytes(forged_entries)).hexdigest(),
        },
    }
    assert verify_supervisor_pack(forged, signing_key.public_key()) == {
        "valid": False,
        "reasons": ["invalid_pack_signature"],
    }

    pack_file = tmp_path / "pack.json"
    pack_file.write_text(json.dumps(pack), encoding="utf-8")

    # 1. Verify via CLI `clearproof verify-pack --json`
    cli_proc = subprocess.run(
        ["node", str(CLI_DIST), "verify-pack", "--pack", str(pack_file), "--public-key", pub_hex, "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_proc.returncode == 0, cli_proc.stderr
    assert json.loads(cli_proc.stdout) == {"valid": True, "reasons": []}

    # 2. Verify Python-signed TRP-v3 bilateral request & response via @clearproof/proof
    vasp_a = Ed25519PrivateKey.generate()
    vasp_b = Ed25519PrivateKey.generate()
    req = sign_bilateral_request(
        {"profile": "clearproof-trp-pilot-v3", "receipt_id": "a" * 64},
        sender_did="did:web:vasp-a.example",
        recipient_did="did:web:vasp-b.example",
        sent_at=1760000200,
        signing_key=vasp_a,
    )
    res = sign_bilateral_response(
        request_id=req.request_id,
        receipt_id="a" * 64,
        responder_did="did:web:vasp-b.example",
        sender_did="did:web:vasp-a.example",
        responded_at=1760000205,
        outcome="accepted",
        reason="verified",
        signing_key=vasp_b,
    )

    bridge_data = {
        "req": req.model_dump(mode="json"),
        "res": res.model_dump(mode="json"),
        "pubA": vasp_a.public_key().public_bytes_raw().hex(),
        "pubB": vasp_b.public_key().public_bytes_raw().hex(),
    }
    bridge_file = tmp_path / "bilateral.json"
    bridge_file.write_text(json.dumps(bridge_data), encoding="utf-8")

    script = (
        "const fs = require('node:fs');"
        f"const sdk = require({json.dumps(str(PROOF_DIST))});"
        f"const d = JSON.parse(fs.readFileSync({json.dumps(str(bridge_file))}, 'utf8'));"
        "const r1 = sdk.verifyBilateralRequestOffline("
        "d.req, d.pubA, { expectedSenderDid: 'did:web:vasp-a.example', now: 1760000200 });"
        "const r2 = sdk.verifyBilateralResponseOffline("
        "d.res, d.pubB, { expectedRequestId: d.req.request_id, "
        "expectedReceiptId: 'a'.repeat(64), now: 1760000205 });"
        "console.log(JSON.stringify({ r1, r2 }));"
    )
    node_proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    out = json.loads(node_proc.stdout)
    assert out["r1"] == {"valid": True, "reasons": []}
    assert out["r2"] == {"valid": True, "reasons": []}
