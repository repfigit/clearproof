"""Offline synthetic crypto checks. No file, credential, network or tenant input."""

import argparse
import json
import math
import platform
import time

import cryptography
from cryptography.exceptions import UnsupportedAlgorithm

from src.crypto.profiles import HYBRID, assessment
from src.sar import hpke_envelope as classical


def benchmark(cases: int) -> dict:
    from src.crypto.hybrid import Binding, Recipient, Signer, seal, unseal

    binding = Binding(
        tenant_id="synthetic",
        recipient_did="did:web:recipient.example",
        transfer_digest="a" * 64,
        context_digest="b" * 64,
        proof_digest="c" * 64,
    )
    payload = b"x" * 1024
    private, public = classical.generate_keypair()
    recipient, signer = Recipient.generate(), Signer.generate()
    recipient_public, signer_public = recipient.public_bytes(), signer.public_bytes()
    timings = {"hpke_v2_seal": [], "hpke_v2_open": [], "hybrid_seal_and_sign": [], "hybrid_verify_and_open": []}

    for run in range(cases + 1):
        start = time.perf_counter_ns()
        original = classical.seal_envelope(payload, public, binding.transfer_digest)
        encrypted = time.perf_counter_ns()
        recovered = classical.open_envelope(original, private, expected_aad=binding.transfer_digest)
        opened = time.perf_counter_ns()
        packet = seal(payload, recipient_public=recipient_public, signer=signer, binding=binding)
        signed = time.perf_counter_ns()
        verified = unseal(packet, recipient=recipient, signer_public=signer_public, expected=binding)
        end = time.perf_counter_ns()
        if recovered != payload or verified != payload:
            raise ValueError("Round trip failed")
        if run:
            for samples, elapsed in zip(
                timings.values(), (encrypted - start, opened - encrypted, signed - opened, end - signed), strict=True
            ):
                samples.append(elapsed / 1_000_000)

    def percentiles(samples: list[float]) -> dict:
        ordered = sorted(samples)
        return {f"p{p}": ordered[math.ceil(p * cases / 100) - 1] for p in (50, 95)}

    return {
        "schema_version": "clearproof-crypto-benchmark-v1",
        "profile": HYBRID,
        "synthetic": True,
        "production_eligible": False,
        "end_to_end_post_quantum": False,
        "python": platform.python_version(),
        "cryptography": cryptography.__version__,
        "cases": cases,
        "warmup_cases": 1,
        "payload_bytes": len(payload),
        "hybrid_packet_bytes": len(packet),
        "recipient_public_bytes": len(recipient_public),
        "signer_public_bytes": len(signer_public),
        "timings_ms": {name: percentiles(samples) for name, samples in timings.items()},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("assess")
    commands.add_parser("benchmark").add_argument("--cases", type=int, default=25)
    args = parser.parse_args(argv)
    if args.command == "assess":
        print(json.dumps(assessment(), indent=2))
        return 0
    if not 1 <= args.cases <= 1000:
        parser.error("Use 1–1000 cases")
    try:
        result = benchmark(args.cases)
    except (ImportError, AttributeError, UnsupportedAlgorithm, ValueError):
        print(json.dumps({"error": "hybrid_benchmark_unavailable_or_failed", "production_eligible": False}))
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
