# Circuit Signals Reference

This document describes the public and private signals of Clearproof's circuits. There is one current proof profile. **Never select a profile by signal count.**

| Profile | Circuit | Public signals | Status |
| --- | --- | --- | --- |
| `pilot-transfer-v3` | `circuits/pilot_compliance.circom` | 8 | **Current** pilot profile. Authoritative spec: [`specs/pilot-transfer-v3.md`](../../specs/pilot-transfer-v3.md) |
| `pilot-transfer-v2` / `v1` | same circuit, earlier depths/binding | 8 | Historical. Current checks reject them; pinned read-only pairing only |
| Legacy | (removed) `circuits/compliance.circom` | 16 (14 inputs + 2 outputs) | **Retired and removed.** Never accept as evidence |

## Current profile: pilot-transfer-v3

Instantiation: `PilotCompliance(32, 20, 20)`, meaning tree depths of 32 (issuance, 2^32 credentials), 20 (authorized issuers) and 20 (sanctions, 2^20 − 2 addresses). The depths and generated runtime constants come from `specs/pilot-signals-v3.json` (ADR 0011) and the circuit has 95,408 constraints. Signal order is fixed by the `main` component and mirrored by `PUBLIC_SIGNALS` in `src/prover/pilot_compliance.py`. The spec and ADRs 0009/0011 are authoritative. The table below records which constraints come from the circuit and which from outside it.

<!-- BEGIN GENERATED PILOT SIGNALS -->

| Index | Signal | Meaning |
| --- | --- | --- |
| 0 | projection_commitment | Poseidon(204, transfer projection, exact credential commitment, issuance root) |
| 1 | authorized_issuer_root | Aggregate authorized-issuer tree root |
| 2 | sanctions_root | Address non-membership tree root |
| 3 | authorization_nullifier | Poseidon(203, holder secret, authorization scope), unchanged from v1 |
| 4 | evaluated_at | Proof evaluation time, bounded unsigned 53-bit integer |
| 5 | proof_expires_at | Exclusive expiry, bounded by transfer/credential expiry and evaluation + 300 seconds |
| 6 | domain_chain_id | Exact EVM deployment chain |
| 7 | domain_registry | Exact nonzero EVM registry address encoded as an integer |

<!-- END GENERATED PILOT SIGNALS -->

The following table explains the independent enforcement duties for those signals.

| # | Signal | In-circuit constraint | Enforced outside the circuit by |
| --- | --- | --- | --- |
| 0 | `projection_commitment` | `== Poseidon(204, transfer_projection_commitment, credential_commitment, issuance_root)` | Verifier reconstructs it from authenticated records; `PilotCurrentRegistry` statement binding |
| 1 | `authorized_issuer_root` | Issuer leaf `Poseidon(103, issuer DID limbs, issuance_root)` is a member | Current-root checks; registry pin 1 (issuers) |
| 2 | `sanctions_root` | Gap non-membership for **both** originator and beneficiary wallets (projection fields 10 and 11) | Current-root checks; registry pin 2 (sanctions) |
| 3 | `authorization_nullifier` | `== Poseidon(203, holder_secret, authorization_scope)`; scope = `Poseidon(202, tenant, transfer ID, nonce, deployment chain, deployment address)` | PostgreSQL consumes it (single use). The registry only mirrors consumed receipts |
| 4 | `evaluated_at` | `== transfer_fields[23]`; credential `issued_at <= evaluated_at < expires_at` | Verifier freshness policy |
| 5 | `proof_expires_at` | 53-bit; `evaluated_at < proof_expires_at <= min(transfer expiry, credential expiry, evaluated_at + 300)` | Registry rejects `> statement.validUntil` |
| 6 | `domain_chain_id` | `== transfer_fields[26]` only; not tied to any real chain | `PilotCurrentRegistry`: `== block.chainid` |
| 7 | `domain_registry` | `== transfer_fields[27]` only | `PilotCurrentRegistry`: `== uint160(address(this))` |

Amount, tier, wallets, jurisdiction, participants and credential fields are all **private**. There is no public amount-tier or SAR signal.

### Soundness properties that must not regress (pilot circuits)

- **Sanctions gap proof (`PilotSanctionsGap`):**
  - The wallet is a raw 160-bit address (`Num2Bits(160)`). Keys are range-checked to 161 bits before `LessThan(161)`.
  - The right key is bounded by the `2^160` sentinel.
  - Adjacency is derived from Merkle path bits (`right_index === left_index + 1`), not taken as free input.
  - Leaves are `Poseidon(301, key)`.
  - The raw-address tree is incompatible with the legacy hashed-key tree (see ADR 0006).
- **Credential (`PilotCredentialValidity`):**
  - Limbs are range-checked (128-bit limbs, 160-bit wallet, 53-bit times, 2-bit KYC tier).
  - Nonzero checks cover the wallet, nonce, tier, holder secret and holder commitment. Jurisdiction bytes must be ASCII A–Z.
  - The issuer screening assertion is constrained to 1.
  - Holder binding is `Poseidon(101, holder_secret)`. The commitment is `Poseidon(102, fields)`, and it must be a member of `issuance_root`.
  - Expected tenant, subject and jurisdiction are bound to private transfer fields.
- **Valuation and tier (`PilotValuation`, `PilotAmountTier`):**
  - Exact 128-bit limb arithmetic with quotient/remainder semantics, and positive operands.
  - Thresholds are positive and strictly ordered. The tier is derived, not supplied.
  - No SAR output.
- **Transfer projection (`PilotTransferProjection`):**
  - Per-field bit widths are checked on all 48 fields.
  - Time ordering: observation ≤ creation ≤ evaluation < transfer expiry ≤ quote expiry.
  - Maximum age is at most 86,400 s, and decimals are at most 18.
  - Both wallets, the asset chain and contract, and the deployment address must be nonzero.
  - Asset chain must equal deployment chain.
  - DID fields may be nonzero only for parties marked as VASPs.

## Retired legacy profile: compliance.circom (16 signals)

The legacy 16-signal profile, its circuits (`compliance.circom`,
`sanctions_nonmembership.circom`, `credential_validity.circom`,
`amount_tier.circom`), its contracts (`ComplianceRegistry`, legacy
`Groth16Verifier`, `SanctionsOracle`), its API routes, SDK and CLI paths and its
test vectors were **retired and removed** in December 2026. It was unsound against
an untrusted prover:

- `wallet_address_hash` was a free private input, so the sanctions non-membership
  check could be run against any wallet the prover chose.
- `actual_amount` was a free private input, so the public amount tier and
  `sar_review_flag` were prover-chosen.
- `credential_validity.circom` had no issuance-tree check, so anyone could mint a
  credential that satisfied it.

Its signal reference is preserved in git history only. Never accept a 16-signal
proof as evidence of anything.

## Pilot credential subcircuit

`circuits/pilot_credential.circom` defines `PilotCredentialValidity(issuance_depth,
issuer_depth)` for `clearproof-credential-v1`. It does not instantiate `main` by
itself; `pilot_compliance.circom` composes it into `pilot-transfer-v3`. Its unit
harness uses two-level trees solely to exercise membership constraints.

`fields[13]` is the credential Poseidon preimage excluding domain tag 102:

| Index | Value | Range |
| --- | --- | --- |
| 0–1 | SHA-256 of canonical issuer DID, high then low limb | 128 bits each |
| 2–3 | SHA-256 of opaque tenant ID, high then low limb | 128 bits each |
| 4–5 | Credential nonce, high then low limb | 128 bits each; jointly nonzero |
| 6 | Subject EVM wallet | 160 bits, nonzero |
| 7 | Poseidon(101, holder secret) | Nonzero BN254 scalar |
| 8 | Uppercase ASCII jurisdiction bytes, big endian | Two bytes A–Z |
| 9 | KYC tier | 1–3 |
| 10–11 | Issued-at and expires-at | 53 bits each |
| 12 | Issuer screening assertion | Must equal 1 |

Other inputs are the holder secret, credential commitment, private issuance root
and path, authorized issuer root and path, expected tenant limbs, expected subject,
expected jurisdiction and evaluation time. Membership paths have boolean indices.
The evaluation time must satisfy `issued_at <= evaluated_at < expires_at`.

In `pilot-transfer-v3`, the expected tenant, subject, jurisdiction and evaluation
time are bound to private transfer fields 4–5, 10, 25 and 23. None is public, and
the legacy SAR advisory signal is absent. (The standalone harness exposes expected
subject/jurisdiction for testing only.) See ADR 0003 for external enrollment and root authority.

## Pilot valuation subcircuits

`pilot_valuation.circom` adds `PilotValuation()` with private inputs
`amount_base_units`, `numerator`, `denominator`, `usd_cents`, and `remainder`.
Each is constrained as an unsigned 128-bit value; all but the remainder must be
positive. Limb arithmetic enforces exact integer quotient/remainder semantics.

`PilotAmountTier()` accepts `usd_cents`, three ordered positive `thresholds` and
`tier`. It exposes no output. `PilotTransferProjection` composes both privately:
amount and tier never become public signals. Policy/valuation provenance is bound
through the projection fields and the registry's policy/valuation pins. See ADR 0004 and `src/prover/pilot_valuation.py` for witness rules.


## Pilot private transfer projection

`PilotTransferProjection` consumes `transfer_fields[48]`, `valuation_remainder`
and the expected `projection_commitment`. Its `authorization_scope` output is
for the parent holder-nullifier construction. The 48 fields are private inputs to
`pilot-transfer-v3`; only their commitment is bound publicly, via signal 0.

| Index | Field |
| --- | --- |
| 0 | `transfer_digest_hi` |
| 1 | `transfer_digest_lo` |
| 2 | `context_digest_hi` |
| 3 | `context_digest_lo` |
| 4 | `tenant_hi` |
| 5 | `tenant_lo` |
| 6 | `transfer_id_hi` |
| 7 | `transfer_id_lo` |
| 8 | `nonce_hi` |
| 9 | `nonce_lo` |
| 10 | `originator_wallet` |
| 11 | `beneficiary_wallet` |
| 12 | `asset_chain` |
| 13 | `asset_contract` |
| 14 | `asset_decimals` |
| 15 | `amount_base_units` |
| 16 | `valuation_numerator` |
| 17 | `valuation_denominator` |
| 18 | `usd_cents` |
| 19 | `valuation_observed_at` |
| 20 | `valuation_expires_at` |
| 21 | `transfer_created_at` |
| 22 | `transfer_expires_at` |
| 23 | `evaluated_at` |
| 24 | `max_transfer_age` |
| 25 | `jurisdiction` |
| 26 | `deployment_chain` |
| 27 | `deployment_address` |
| 28 | `policy_digest_hi` |
| 29 | `policy_digest_lo` |
| 30 | `catalog_digest_hi` |
| 31 | `catalog_digest_lo` |
| 32 | `threshold_2` |
| 33 | `threshold_3` |
| 34 | `threshold_4` |
| 35 | `private_tier` |
| 36 | `originator_did_hi` |
| 37 | `originator_did_lo` |
| 38 | `originator_is_vasp` |
| 39 | `beneficiary_did_hi` |
| 40 | `beneficiary_did_lo` |
| 41 | `beneficiary_is_vasp` |
| 42 | `valuation_source_hi` |
| 43 | `valuation_source_lo` |
| 44 | `valuation_evidence_hi` |
| 45 | `valuation_evidence_lo` |
| 46 | `valuation_digest_hi` |
| 47 | `valuation_digest_lo` |

See ADR 0005 for canonical-record binding and trust boundaries.

## Composed profile

The composed circuit `pilot_compliance.circom` is the current `pilot-transfer-v3`
profile described at the top of this document. See
[ADR 0006](../adr/0006-composed-pilot-transfer.md) for private fields, tree bounds and
trust requirements, and [ADR 0009](../adr/0009-credential-bound-pilot-profile.md) for
the v1 → v2 change (signal 0 now binds the exact credential and issuance root). See
[ADR 0011](../adr/0011-production-tree-depths.md) for the v2 → v3 change (tree depths
from 8/8/8 to 32/20/20; same signals, new keys).
