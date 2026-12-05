# CIRCUITS/ AGENTS.md

**Scope:** Circom circuits (Groth16/BN254). They are the cryptographic correctness root of Clearproof's transfer evidence.

## OVERVIEW

One current proof profile lives here. **Never select a profile by signal count.**

The legacy 16-signal profile (`compliance.circom` with `sanctions_nonmembership.circom`,
`credential_validity.circom`, `amount_tier.circom`, `lib/poseidon_hasher.circom` and the
Noir spikes) was **retired and removed**. It was unsound against an untrusted prover:
`wallet_address_hash` and `actual_amount` were free private inputs, so the sanctions check
and the amount tier / SAR flag were prover-chosen, and `credential_validity.circom` had no
issuance-tree check, so anyone could mint a credential. Do not restore it.

Current pilot constants and public `main` declaration are generated from
`specs/pilot-signals-v3.json` by `scripts/generate_signal_constants.py`.
Run it with `--check` to check drift; edit the structured source before regenerating.
This does not approve artifacts: parameter or signal-meaning changes still need a
new profile, matching keys and a reviewed migration. The generator leaves the
staged wallet-ownership definitions separate.

| Profile | Main circuit | Public signals | Status |
|---------|--------------|----------------|--------|
| `pilot-transfer-v3` | `pilot_compliance.circom` | 8 | **Current.** Spec: `specs/pilot-transfer-v3.md` (authoritative), ADRs 0009 and 0011 |
| `pilot-transfer-v2` / `v1` | same circuit, earlier depths/binding | 8 | Historical. Current checks reject them |
| Legacy | (removed) `compliance.circom` | 16 (14 in + 2 out) | **Retired and removed.** Unsound against an untrusted prover; never accept as evidence |

The current profile proves all of the following without revealing any of them publicly:
- The exact private transfer projection. Only a commitment is public.
- A valid, holder-bound credential issued under an authorized issuer.
- Sanctions non-membership for **both** the originator and beneficiary wallets.
- Exact valuation and a private tier.
- A single-use authorization nullifier and a bounded expiry.

Amount, tier, wallets, jurisdiction and participants stay private. There is no public amount-tier or SAR signal.

## STRUCTURE
```
circuits/
├── pilot_compliance.circom           # CURRENT main: PilotCompliance(32, 20, 20), 8 public signals
├── pilot_transfer.circom             # PilotTransferProjection: 48 private fields → commitment + authorization scope
├── pilot_credential.circom           # PilotCredentialValidity: credential, holder, issuance + authorized-issuer membership
├── pilot_sanctions.circom            # PilotSanctionsGap: raw-address gap non-membership
├── pilot_valuation.circom            # PilotValuation (exact 128-bit arithmetic), PilotAmountTier (private tier)
├── wallet_ownership_credential.circom # Staged extension only; no verifier accepts it (docs/internal/WALLET_OWNERSHIP.md)
├── wallet_ownership_credential_bls12381.circom # Staged BLS12-381 variant of the extension
├── lib/
│   ├── merkle_tree.circom            # Poseidon MerkleProof / MerkleTreeVerifier (binary path indices)
│   └── poseidon_bls12381.circom      # BLS12-381 Poseidon (staged extension only)
├── generated/                        # pilot_constants / pilot_main (from specs/pilot-signals-v3.json)
└── (compiled artifacts live outside the repo; see scripts/test_development_circuits.py)
```

## WHERE TO LOOK
| Task | Location | Notes |
|------|----------|-------|
| Change the current public ABI | `pilot_compliance.circom` main + `src/prover/pilot_compliance.py` (`PUBLIC_SIGNALS`, `PROFILE`) + `PilotGroth16Verifier.sol` / `PilotCurrentRegistry.sol` + `packages/proof/src/authorization.ts` + `specs/pilot-transfer-v3.md` | Breaking change. It needs a new profile name, new keys and fixtures; never reuse v3 |
| Change a tree depth | `pilot_compliance.circom` main + `src/registry/pilot_tree.py` constants | Changes the keys, so it needs a new profile name (ADR 0011); check the constraint count against the ptau size (2^17) |
| Change projection fields | `pilot_transfer.circom` + `src/prover/pilot_projection.py` + `packages/proof` canonical code | ADR 0005; field table in `docs/internal/CIRCUIT_SIGNALS.md` |
| Change credential layout | `pilot_credential.circom` + `src/protocol/credential.py` + `src/prover/pilot_compliance.py` witness | ADR 0003/0009; commitment domain 102 |
| Change pilot sanctions logic | `pilot_sanctions.circom` + `src/prover/pilot_roots.py` / tree builder | Raw-address tree, leaf domain 301 (ADR 0006) |
| Change valuation/tier | `pilot_valuation.circom` + `src/prover/pilot_valuation.py` | ADR 0004 (valuation arithmetic) |

## CURRENT PROFILE: pilot-transfer-v3

`PilotCompliance(32, 20, 20)`: issuance depth 32, authorized-issuer depth 20, sanctions depth 20 (2^20 − 2 addresses), 95,408 constraints. See ADR 0011.

Public signals, in exact order (on-chain ABI):
1. `projection_commitment` — `Poseidon(204, transfer_projection_commitment, credential_commitment, issuance_root)`
2. `authorized_issuer_root`
3. `sanctions_root`
4. `authorization_nullifier` — `Poseidon(203, holder_secret, authorization_scope)`
5. `evaluated_at` — equals projection field 23
6. `proof_expires_at` — `evaluated_at < exp <= min(transfer expiry, credential expiry, evaluated_at + 300)`
7. `domain_chain_id` — equals projection field 26; **no link to a real chain in-circuit**
8. `domain_registry` — equals projection field 27; **no link to a real address in-circuit**

`PilotCurrentRegistry` checks signals 7 and 8 against `block.chainid` and `uint160(address(this))`. PostgreSQL, not the circuit or contract, consumes the nullifier. Per-signal enforcement is tabulated in `docs/internal/CIRCUIT_SIGNALS.md`.

Poseidon domain tags in use by the pilot circuits: 101 holder, 102 credential commitment, 103 issuer leaf, 202 authorization scope, 203 nullifier, 204 outer projection binding, 301 sanctions leaf, 111 wallet-ownership extension.

## SOUNDNESS PROPERTIES THAT MUST NOT REGRESS (pilot)

- **PilotSanctionsGap:**
  - The wallet is a raw 160-bit address (`Num2Bits(160)`). Keys are checked to 161 bits before `LessThan(161)`, and the right key must be `<= 2^160` (sentinel).
  - Adjacency is derived from path bits: `right_index === left_index + 1`.
  - It runs for **both** parties (projection fields 10 and 11).
- **PilotCredentialValidity:**
  - Range checks: 128-bit limbs, 160-bit wallet, 53-bit times, 2-bit tier, ASCII A–Z jurisdiction bytes.
  - Nonzero checks: wallet, nonce (jointly), tier, holder secret, holder commitment.
  - The issuer screening assertion (`fields[12]`) is constrained to 1.
  - `issued_at <= evaluated_at < expires_at`.
  - The commitment is a member of `issuance_root`. The issuer leaf binds `issuance_root` and is a member of `authorized_issuer_root`.
  - Expected tenant, subject and jurisdiction come from private projection fields, never from free inputs.
- **PilotValuation / PilotAmountTier:**
  - Exact limb multiplication with range-checked carries.
  - `remainder < denominator`.
  - Amount, numerator, denominator and USD cents are positive.
  - Thresholds are positive and strictly ordered. The tier is derived.
  - No SAR output.
- **PilotTransferProjection:**
  - All 48 fields are width-checked.
  - Time ordering: observation ≤ creation ≤ evaluation < transfer expiry ≤ quote expiry.
  - Age ≤ max age ≤ 86,400 s, and decimals ≤ 18.
  - Wallets, asset chain and contract, and deployment address are nonzero.
  - Asset chain == deployment chain.
  - Non-VASP parties carry no DID limbs.
- **The outer binding (signal 0) must include the exact credential commitment and issuance root.** This is the v1 → v2 credential-substitution fix (ADR 0009).

## LIBS

**merkle_tree.circom**
- `MerkleProof(depth)`: generic Poseidon membership proof, used by `PilotCredentialValidity` (issuance and authorized-issuer trees) and `PilotSanctionsGap`.
- Path indices are constrained to binary; ordering uses `MultiMux1`.

## COMMANDS

```bash
# Pilot circuit tests (compile pilot_compliance.circom when circom + node are available; otherwise skip)
uv run python -m pytest tests/unit/test_pilot_compliance.py tests/unit/test_pilot_credential.py \
  tests/unit/test_pilot_valuation.py tests/unit/test_pilot_projection.py -v

# Compile and prove the pilot profile with isolated, unapproved development keys (new output dir)
.venv/bin/python scripts/test_development_circuits.py /absolute/new-development-artifacts

# Static analysis (Circomspect; allowlisted findings only)
bash scripts/circuit_lint.sh
```
