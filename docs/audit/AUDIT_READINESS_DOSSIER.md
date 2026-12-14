# Clearproof External Audit Readiness Dossier (Gate F5)

**Status:** Pre-audit (`development-unapproved`)  
**Target Profile:** `pilot-transfer-v3` (8 public signals, 32/20/20 Merkle depths)  
**Source version:** `0.11.0` plus unreleased changes. Pin the reviewed commit using the scope manifest below.

---

## 1. Purpose & Non-Claims

This dossier consolidates the exact cryptographic, smart-contract, circuit, storage, and operational scope required for an independent external security audit and multi-party trusted setup ceremony (Roadmap Gate F5).

Clearproof is **not independently audited**. All current proving and verification keys are development-only (`assurance = "development-unapproved"`). No mainnet deployment is authorized until:
1. External cryptographic, circuit, smart-contract, and API security audits complete with all critical/high findings resolved.
2. A documented multi-party Phase-2 trusted setup ceremony produces verifiable proving/verification keys (pinned by SHA-256 manifest digest and runtime codehash).
3. Hardware-backed KMS/HSM key wrapping (`VaultTransitKeyProvider` or certified cloud HSM) and independent multi-operator root quorum authorities are provisioned.

---

## 2. In-Scope Cryptographic & Protocol Components

### 2.1 Zero-Knowledge Circuits (`circuits/`)
- **Primary circuit:** `circuits/pilot_compliance.circom` (`PilotCompliance(32, 20, 20)`, 8 public signals, 48-field private projection).
  - Sub-circuits: `pilot_transfer.circom`, `pilot_valuation.circom`, `pilot_credential.circom`, `pilot_sanctions.circom`.
  - Canonical signal & constant specification: `specs/pilot-signals-v3.json` (enforced across Python, TypeScript, Solidity, and Circom via `scripts/generate_signal_constants.py --check`).
- **Staged BLS12-381 arithmetic:** `circuits/lib/poseidon_bls12381.circom`, `circuits/wallet_ownership_credential_bls12381.circom` (pre-audit, pending BLS12-381 Phase-1 `.ptau` pinning).
- **Retired and removed:** the historical 16-signal `compliance.circom` legacy profile (December 2026); it is not part of the audit scope.

### 2.2 Solidity Smart Contracts (`packages/contracts/contracts/`)
All contracts compile with Solidity `0.8.24` (`optimizer runs = 200`) and enforce 100% Istanbul line/statement/branch/function coverage on the pilot suite:

| Contract | Audit Scope & Security Invariants |
| --- | --- |
| `PilotGroth16Verifier.sol` | Immutable BN254 Groth16 verifier (`8` signals), scalar-field `< r` checks, `artifactManifestDigest` and `verificationKeyCommitment` immutables. |
| `PilotGroth16VerifierBLS.sol` | Apache-2.0 8-signal BLS12-381 verifier over EIP-2537 precompiles (`0x0c` G1MSM, `0x0f` PAIRING); rejects infinity points, non-canonical `Fp`, and signals `>= r`. |
| `PilotVerifierRouter.sol` | Timelocked (`minTimelock > 0`), codehash-pinned verifier router supporting BN254 (`verifyProof`) and curve-agnostic bytes (`verifyProofBytes`), retirement grace (`evaluated_at <= retiredAt`), and emergency kill switch (`EMERGENCY_ROLE`). |
| `PilotQuorumCheckpoint.sol` | On-chain N-of-M multi-operator root checkpointing; automatically sets `halted[tenantHash] = true` on conflicting roots for the same `(tenantHash, rootScope, epoch, revision)`. |
| `PilotGovernedRegistry.sol` | Pinned to `PilotVerifierRouter` + `PilotQuorumCheckpoint` codehashes; enforces `domain_chain_id == block.chainid`, `domain_registry == address(this)`, `proof_expires_at - evaluated_at <= 300s`, non-zero nullifier replay protection, and live quorum root match (`!halted && isCurrent`). |
| `PilotCurrentRegistry.sol` & `PilotRootCheckpoint.sol` | Single-publisher pilot checkpoint and receipt mirror contracts (kept backward-compatible). |

### 2.3 Python Runtime, Storage & Cryptographic Boundaries (`src/`)
- **Canonical Encoding & Domain Separation:** `src/protocol/canonical.py` (parity verified byte-for-byte against `packages/proof/src/canonical.ts`).
- **Envelope Encryption & KMS:** `src/storage/pilot_cipher.py` (`RecordCipher` `CPK1` per-record AES-256-GCM DEK wrapping + `rewrap()`) and `src/storage/key_provider.py` (`LocalKeyringProvider`, `VaultTransitKeyProvider`).
- **PostgreSQL Durability (Migrations 1–32):**
  - Migration 30: `pilot_worm_audit` (DB-level `BEFORE UPDATE OR DELETE` immutability trigger) + Ed25519 signed FATF Supervisor Packs with strict BSA § 5318(g)(2) anti-tipping-off key redaction (`src/services/supervisor_export.py`).
  - Migration 31: `tenant_api_keys` (SHA-256 hashed secrets, RBAC roles, atomic rotation/revocation) + `JWT_PUBLIC_KEYS` (`kid`) rotation.
  - Migration 32: `pilot_bilateral_replay` (`BilateralReplayStore` cross-worker atomic `request_id` deduplication).
- **Bilateral Interoperability:** HTTP TRP-v3 (`src/services/bilateral_transport.py`), RFC 9180 HPKE v2 (`src/sar/pilot_envelope.py`), `UnifiedBilateralAdapter` bridging TRP-v3, TRISA gRPC `SecureEnvelope`, and TAIP-10 Ed25519 VPs (`src/services/interop_bridge.py`).
- **Multi-Operator Root Quorum & Sanctions:** `src/protocol/root_quorum.py`, `src/services/quorum_roots.py` (disagreement halt + WORM audit), `src/services/sanctions_rescreening.py` (raw hex addresses only; never resolves ENS).
- **Asset Identifiers:** Canonical lowercase EVM CAIP-19 (`eip155:<chain-id>/erc20:<addr>` and `eip155:<chain-id>/slip44:60` projected via EIP-7528 sentinel `0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee`), mirrored in `packages/proof/src/caip19.ts`.

### 2.4 Standalone Offline Verifiers (`packages/proof/`, `packages/cli/`, `apps/docs/`)
- Pure-TypeScript Node & WebCrypto offline verifiers for `pilot-transfer-v3` proofs, WORM checkpoints, FATF supervisor packs, TRP-v3 bilateral messages, and N-of-M root quorums (`packages/proof/src/pilot-verifier.ts`, `apps/docs/src/regulator-verifier.ts`).
- Pure-Node operator CLI (`packages/cli/`) with zero Python runtime required for offline verification (`verify-pack`, `quorum verify`, `bilateral verify-request/verify-response`, `custody-sign`, `sandbox`).

---

## 3. Verification & Ceremony Gate Checklist

| Gate | Requirement | Automated Check / Reference |
| --- | --- | --- |
| Signal & ABI Parity | Python, TS, Solidity, and Circom constants match `specs/pilot-signals-v3.json` | `uv run python scripts/generate_signal_constants.py --check` |
| Protobuf Parity | Generated gRPC TRISA stubs match `protos/` | `bash scripts/regen_protobufs.sh --check` |
| OpenAPI Parity | Committed `specs/openapi-pilot-v1.json` matches FastAPI routes | `uv run python scripts/export_openapi.py --check` |
| Route Contract Parity | Mounted routes match `@clearproof/proof` & `apps/docs/app/docs/api/page.mdx` | `tests/unit/test_api_route_contract.py` |
| Release Version Lock | All workspace manifests, lockfiles, Python version & `PROJECT_STATUS` match | `tests/unit/test_release_versions.py` |
| License / SPDX Hygiene | 100% REUSE 3.3 compliance (Apache-2.0 / MIT) | `uvx reuse lint` |
| Coverage Floor | 100% branch coverage on Python `src/`, 100% Stmts/Branches/Funcs/Lines across TS & audited Solidity contracts | `pytest --cov-branch`, `vitest --coverage`, `hardhat coverage` |
| Trusted Setup Ceremony | Multi-party Phase-2 ceremony + pinned Phase-1 `.ptau` + independent transcript verification | `docs/internal/CEREMONY_RUNBOOK.md` |
| Live Multi-VASP Demo | Declarative 2-VASP + PostgreSQL 18 + Vault Transit dev validation | `compose.demo.yaml` |


## 4. Assemble a reproducible handoff

Work from a clean, reviewed checkout. Keep handoff files outside the repository.
The manifest tool validates the pinned circuit sources and records SHA-256
digests of tracked working files in the listed runtime, test, SDK, contract,
script, specification and build paths. It flags pending edits and untracked
files in those paths. It omits untracked content, development artifacts and
operator configuration. A dirty export is a local preview only.

```bash
packet=$(mktemp -d)
uv run python scripts/export_audit_scope.py > "$packet/scope.json"
uv run python scripts/export_audit_scope.py --check "$packet/scope.json"
uv run python scripts/generate_signal_constants.py --check
uv run python scripts/export_openapi.py --check
uv run python -m pytest -q tests/unit/test_preaudit_profile.py tests/unit/test_release_versions.py
```

Transmit the reviewed commit ID and the digest of the scope file through
an independent channel. A reviewer should check out that commit and run
`--check` against the received file. The check rejects pending changes,
a different revision or any difference in the exported bytes. The tool
does not sign the manifest, compile circuits or approve proving keys.

For a separate artifact review, provide the independently trusted pre-audit
manifest digest, compiled R1CS directory and build provenance. Run
`uv run python -m src.prover.preaudit_profile --trusted-digest "$PIN" --r1cs-dir "$R1CS_DIR"`.
Keep the development setup distinct from the [ceremony record](../internal/CEREMONY_RUNBOOK.md).

### Review evidence to request

| Boundary | Evidence for the independent reviewer |
| --- | --- |
| Circuit and verifier | Signal order, statement and witness mappings, compiler versions, R1CS hashes and negative fixture results |
| Authorization | Replay and concurrent revocation tests, policy validity at commit and database migration tests |
| Storage | Key rotation, cancellation under provider latency, tenant isolation and recovery tests |
| Re-screening | Exact retries, changed address sets, inserts behind cursors, per-page revocations and final coverage counts |
| Offline review | Independently pinned signer key, original signed pack, redaction boundaries and rejected tamper cases |

Record the reviewer, scope exclusions, tool versions, failed or skipped
checks, unresolved findings and retest commit. The
[synthetic evaluation](../evaluation/offline-evaluation.md) exercises only
the local exchange and supervisor pack. It cannot close the circuit,
trusted setup or deployment review gates.
