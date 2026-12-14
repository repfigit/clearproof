# Post-Quantum Exposure Assessment

The supported pilot uses HPKE v2. Captured envelopes may remain sensitive for years. Prioritize recipient encryption because changing a key later cannot protect copies already collected. The [experimental profile](../../specs/experimental-hybrid-v1.md) lets developers measure hybrid encryption and two signatures on synthetic records today. No pilot route accepts these packets.

See the [migration research brief](../RESEARCH-post-quantum-migration.md) for interoperability results, transport limits and promotion criteria.

## Reproduce the assessment

Run from a trusted source checkout after installing the npm workspaces and building the CLI.

```sh
uv sync --locked --all-extras
node packages/cli/dist/index.js crypto assess
node packages/cli/dist/index.js crypto benchmark --python .venv/bin/python --cases 100
.venv/bin/python -m pytest -q tests/unit/test_hybrid_crypto.py
```

Use `crypto assess --require-hybrid` as a policy check. It prints the inventory and exits 1 while the pilot lacks mandatory hybrid recipient encryption or mandatory dual signatures. Passing those two checks alone would still leave the proof and settlement layers to assess. The CLI reads a bundled source inventory. It cannot inspect a running service, a partner or a key store. Regenerate after reviewing protocol changes with `.venv/bin/python -m src.crypto assess > packages/cli/src/crypto-assessment.json`. The unit suite checks parity.

The benchmark uses temporary keys and checks every recovered 1 KiB synthetic payload. It discards one warmup and reports nearest-rank p50 and p95 in milliseconds for 1–1000 measured cases. The hybrid timings include both signatures. The v2 timings cover encryption and decryption alone. Key generation, networking, proof generation, storage and KMS latency are excluded. A failed or unavailable backend stops the experiment.

## Migration priorities

| Surface | Current dependency | Work before a production claim |
| --- | --- | --- |
| Transfer and export confidentiality | X25519 HPKE v2 with AES-256-GCM | Authenticate both recipient keys, enforce minimum suite per peer and prevent downgrade. Inventory retained copies, backups and exports. |
| Authority and evidence | Ed25519 on roots, facts, decisions and exchanges | Bind both verification keys to an authorized identity, role and validity interval. Require both signatures on each versioned record. Plan revocation and historical validation. |
| Stored records | AES-256-GCM, HKDF-SHA256 and optional external wrapping | Verify wrapping keys, rotation, restore procedures and provider support for every deployment. |
| Proof soundness | Groth16 over pairing curves, Poseidon commitments | Evaluate a separate transparent hash-based proof profile with explicit quantum security parameters. Recheck the transfer statement, hash parameters, proof size and verifier cost. |
| Wallets, custody and chain | Ethereum accounts, contract wallets, provider signatures and chain consensus | Review each wallet and provider path, including RSA and Ed25519 integrations. Require an independent settlement migration plan. |
| Network and time | TLS, partner infrastructure and timestamp authorities | Inspect negotiated protocols, certificate chains and archived evidence at each trust boundary. |

## Promotion criteria

1. Freeze the suite and encoding after independent cryptographic review. Reproduce fixtures in both directions and test malformed packets, expiry, key substitution, replay and downgrade.
2. Define authenticated discovery and rotation, including overlap and revocation. Record a minimum acceptable profile outside the packet. Reject missing capabilities when hybrid protection is required.
3. Exercise partner interoperability, KMS recovery and rollback with synthetic data. Bound packet sizes throughout transports and storage. Verify rollback cannot silently lower the required policy.
4. Review proofs, signatures and settlement independently before making any end-to-end claim.

[NIST's post-quantum standards](https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved) cover ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205). Clearproof's packet framing and trust model are project-specific. No certification is claimed.
