# Test vectors

These are development fixtures, not production attestations.

| Directory | Content |
| --- | --- |
| `wallet-ownership/` | Canonical wallet-ownership challenge vectors (v1 and EIP-4361 v2), used by `tests/unit/test_wallet_ownership.py`. See `docs/internal/WALLET_OWNERSHIP.md`. |

The current `pilot-transfer-v3` profile has no committed proof vector. Its
happy-path witness is synthesized deterministically by `synthetic_case` in
`tests/unit/test_pilot_compliance.py`, and real proofs come from fresh,
unapproved development keys built by `scripts/test_development_circuits.py`.

The historical legacy 16-signal vectors (`compliance/`, `compliance-bls/`) were
removed when the legacy profile was retired. That profile was unsound against an
untrusted prover (free wallet-hash and amount inputs; no issuance-tree check on
credentials), so its proofs must not be used as evidence.
