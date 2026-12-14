"""Public synthetic data only. No pilot API, service or database is involved."""

import base64
import hashlib
import json
import runpy
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

from src.crypto import hybrid
from src.crypto.__main__ import main
from src.crypto.profiles import HYBRID, assessment
from src.sar.hpke_envelope import generate_keypair, seal_envelope
from tests.unit.test_pilot_envelope import case as case

ROOT = Path(__file__).resolve().parents[2]


def test_node_interop_vector():
    vector = json.loads((ROOT / "tests/interop/hybrid-vector.json").read_bytes())
    # Public, deterministic X-Wing test seed used by the independent JS generator.
    expanded = hashlib.shake_256(bytes(range(32))).digest(96)
    recipient = hybrid.Recipient(
        mlkem.MLKEM768PrivateKey.from_seed_bytes(expanded[:64]),
        x25519.X25519PrivateKey.from_private_bytes(expanded[64:]),
    )
    plaintext = hybrid.unseal(
        base64.b64decode(vector["packet"], validate=True),
        recipient=recipient,
        signer_public=base64.b64decode(vector["signer"], validate=True),
        expected=hybrid.Binding.model_validate(vector["binding"]),
    )
    assert plaintext == vector["plaintext"].encode()


@pytest.mark.parametrize("length", [1, 1024, 32768])
def test_bound_hybrid_round_trip_and_substitution(case, length):
    transfer, context, _, _, _, expected = case
    binding = hybrid.Binding.from_transfer(transfer, context, expected["proof_digest"])
    recipient, signer = hybrid.Recipient.generate(), hybrid.Signer.generate()
    plaintext = b"s" * length
    send = dict(recipient_public=recipient.public_bytes(), signer=signer, binding=binding)
    receive = dict(recipient=recipient, signer_public=signer.public_bytes(), expected=binding)
    packet = hybrid.seal(plaintext, **send)
    assert len(packet) == hybrid.OVERHEAD + length
    assert hybrid.seal(plaintext, **send) != packet
    assert hybrid.unseal(packet, **receive) == plaintext
    # Prefix, ML-KEM, X25519, encrypted payload, Ed25519 and ML-DSA signatures.
    for index in (0, len(HYBRID) + 1, len(HYBRID) + 1089, len(HYBRID) + 1121, -3373, -1):
        changed = bytearray(packet)
        changed[index] ^= 1
        with pytest.raises(ValueError, match="Invalid hybrid envelope"):
            hybrid.unseal(bytes(changed), **receive)
    for key, value in [
        ("recipient", hybrid.Recipient.generate()),
        ("signer_public", hybrid.Signer.generate().public_bytes()),
        ("signer_public", signer.public_bytes()[:32]),
        ("expected", binding.model_copy(update={"tenant_id": "another"})),
        ("expected", binding.model_copy(update={"proof_digest": "0" * 64})),
    ]:
        with pytest.raises(ValueError, match="Invalid hybrid envelope"):
            hybrid.unseal(packet, **{**receive, key: value})
    _, classical_key = generate_keypair()
    for invalid in (packet[:-3309], b"", json.dumps(seal_envelope(plaintext, classical_key, "test")).encode()):
        with pytest.raises(ValueError):
            hybrid.unseal(invalid, **receive)
    with pytest.raises(ValueError):
        hybrid.seal(plaintext, **{**send, "recipient_public": classical_key})
    for invalid in (b"", b"s" * 32769):
        with pytest.raises(ValueError):
            hybrid.seal(invalid, **send)


def test_assessment_matches_packaged_cli(capsys):
    assert main(["assess"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report == assessment() == json.loads((ROOT / "packages/cli/src/crypto-assessment.json").read_bytes())
    assert report["inventory"]["recipient_and_export_encryption"]["version"] == 2
    assert not report["hybrid_recipient_required"] and not report["end_to_end_post_quantum"]


def test_benchmark_and_fail_closed(monkeypatch, capsys):
    assert main(["benchmark", "--cases", "2"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["hybrid_packet_bytes"] == hybrid.OVERHEAD + result["payload_bytes"]
    assert result["cases"] == 2 and not result["production_eligible"]
    for samples in result["timings_ms"].values():
        assert 0 <= samples["p50"] <= samples["p95"]
    with pytest.raises(SystemExit) as exc:
        main(["benchmark", "--cases", "0"])
    assert exc.value.code == 2
    monkeypatch.setattr(hybrid, "unseal", lambda *args, **kw: b"wrong")
    assert main(["benchmark"]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "hybrid_benchmark_unavailable_or_failed"


def test_module_entry(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["src.crypto", "assess"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("src.crypto.__main__", run_name="__main__")
    assert exc.value.code == 0
