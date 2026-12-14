# Clearproof post-quantum migration decision

- **Research Date:** 2026-12-13
- **Depth Tier:** exhaustive
- **Confidence:** MEDIUM
- **Decision Question:** Which protections can Clearproof introduce first, and what evidence would justify using them with real transfer data?
- **Collection Engine:** Firecrawl developer, government, paper and web indexes, with direct web verification of primary sources. Used arXiv when IACR full text was unavailable.

## 1. Executive Summary & Recommendation

**Recommendation:** Fund a two-party synthetic pilot for recipient encryption and signed packets. Keep the experimental format out of real transfers. Make authenticated key distribution and a minimum profile for each partner the first engineering deliverable. A peer who can redirect encryption to a different key defeats the intended protection even if both algorithms work perfectly. The current trust store and discovery protocol accept only classical keys [E18–E20].

Prioritize confidentiality because attackers could record ciphertext today and decrypt it in the future. Inventory exports and retained copies alongside outbound transfers. Re-encrypting controlled archives can reduce future exposure but cannot recover copies already collected [E01, E06–E08, E21]. Do not send a v2 copy of the same protected content as a compatibility measure.

**What we can say today.** Clearproof has an experimental hybrid encryption and dual-signature implementation with synthetic interoperability in both directions. The supported pilot still uses classical recipient encryption, issuer and evidence signatures, wallet authentication and Groth16. The assessment is a bundled source inventory. A successful local benchmark says nothing about a partner's configuration.

**Correction to the earlier assessment.** The experimental parser rejects malformed or classical packets. That establishes format isolation. A downgrade could still occur before encryption if the sender selects a weaker profile. End-to-end downgrade resistance requires authenticated policy at both endpoints [E06, E18–E20].

## 2. Option Comparison & Trade-Off Matrix

| Option | Benefit | Cost or unresolved risk | Decision |
|---|---|---|---|
| Continue v2 | Existing partners and operational controls | Captured X25519 ciphertext remains exposed to future quantum decryption [E01, E19] | Supported baseline only |
| Hybrid TLS alone | Protects a negotiated connection | Stored v2 envelopes, exports and downstream hops remain separate risks [E02, E21] | Complementary control |
| Pure ML-KEM and ML-DSA | Fewer keys and smaller signatures than dual operation [E03, E04, E12] | Relies on the new families alone. Partner and module support unverified | Compare in the partner trial |
| Library hybrid HPKE plus dual signatures | Working cross-language packet and a classical component [E07–E11, E23–E25] | Two key lifecycles per role, draft dependency, custom transcript | Preferred synthetic trial |
| Transparent proof verified directly | Can remove pairing dependence from the proof check [E15–E17] | New verifier, prover, audit and cost model. Chain dependencies remain | Parallel feasibility study |
| STARK wrapped only in Groth16 | Existing ecosystem supports compact final receipts [E15] | A verifier that accepts only the outer pairing proof still depends on its soundness [E13, E22] | Exclude from a quantum-resistant verification claim |

### What the measurements establish

Python 3.12.13 with cryptography 51.0.0 sealed fresh packets for an ephemeral Node 26.5.1 recipient. Node used HPKE-JS and native signature verification. Both signatures and the recovered bytes matched for all three cases. The existing fixture exercises the opposite direction. The seven focused Python tests passed. These implementations may share cryptographic dependencies. The tests give interoperability evidence, with no independent security audit [E09, E23, E25].

| Plaintext bytes | Binary packet | Padded base64 characters | 2,048-character chunks for whole packet |
|---:|---:|---:|---:|
| 1 | 4,544 | 6,060 | 3 |
| 1,024 | 5,567 | 7,424 | 4 |
| 32,768 | 37,311 | 49,748 | 25 |

Fixed overhead is 4,543 bytes. Signatures alone consume 3,373 bytes. The pilot parser accepts up to 22 **ciphertext** chunks. Putting an entire maximum-size packet in that field would exceed this limit and violate the v2 schema. Define a distinct bounded format and account for metadata, signatures, JSON and transport limits. The canonical encoder also limits individual strings to 4,096 characters and records to 65,536 bytes ([encoder](../src/protocol/canonical.py)). A single base64 ML-DSA-65 signature takes 4,412 characters. Even splitting signatures into their own fields needs a chunking or binary strategy [E18, E19, E23].

| Single-process operation, 1 KiB | Median ms | p95 ms |
|---|---:|---:|
| v2 seal | 0.106 | 0.151 |
| v2 open | 0.133 | 0.159 |
| Hybrid seal and sign twice | 0.382 | 0.780 |
| Verify twice and open | 0.319 | 0.391 |

One warmup, 1,000 sequential round trips, nearest-rank percentiles. The earlier 100-case run was faster. Machine load was uncontrolled. The baseline lacks signatures, so the difference cannot be assigned to ML-KEM alone. Excludes key generation, KMS calls, persistence, network and proof work. Benchmark equivalent authenticated workflows at partner concurrency before setting service objectives [E24].

### Implementation decisions

1. **Key authority and rollback.** Start with independently pinned peer records. Bind tenant, VASP identity, chain, registry, role, allowed profile, key pair fingerprints, validity, revocation and monotonic policy version. Keep separate encryption and signing keys. Require independent control of the initial pins and authenticated rotation. Prevent a stale cache, missing capability or retry from lowering the local minimum. Keep the previous private recipient key only under a documented historical access policy. Test backup restoration with the actual key representation. Python generates separate component keys, while the test fixture expands a public seed. Public interoperability does not demonstrate interchangeable private backups [E08–E11, E18–E20].
2. **Replay and retries.** Bind a versioned purpose, sender, recipient, policy epoch, issued time and expiry alongside the existing transfer, context, tenant and proof digests. Verify both signatures before opening. Atomically record the business authorization and its idempotency key using the existing consumption boundary. An identical retry should return the original result. Reject conflicting reuse. Randomized packet bytes alone cannot identify duplicate business requests. Offline archival reads must remain possible [E06, E18, E19].
3. **Evidence and exports.** The two signatures cover ciphertext and reconstructed context. They do not make an Ed25519 issuer root, valuation, decision or receipt independently quantum-resistant. Define a separate purpose and authority for each signed record. Preserve historical trust snapshots and an independently verifiable chronology. The export service accepts up to 8 MiB of plaintext, 256 times the experiment's limit. Give exports a separately bounded profile, dedicated keys and full-size restore tests. Never split an export into independently reorderable packets [E02, E11, E18, E21].
4. **Standards and providers.** Keep the library KEM. Pin the draft revision and vectors, and review changes before expiry. The X.509 scheme in RFC 10073 specifies its own message preparation and encoding. Clearproof signs a common custom transcript with pure signatures. Matching algorithm names do not establish RFC compatibility. Do not reuse component keys across standalone and composite roles. For federal procurement, request the provider's module certificate, approved service and parameter coverage, deployment mode and key custody evidence. FIPS 203 and 204 specify algorithms. Validation of this deployment is [UNVERIFIED] [E01–E05, E07–E12].
5. **Proof system.** Prototype one off-chain transparent proof of the actual statement. Preserve all eight public signal meanings, private issuance path, issuer membership, sanctions non-membership, valuation rules, domain binding and nullifier behavior. Verify the statement directly against identical accepted and rejected fixtures. Reassess Poseidon parameters, field conversions, zero knowledge, commitment assumptions and quantum soundness of the specific noninteractive transform. Measure witness memory, proving time, proof bytes, verification and local EVM costs. The [router](../packages/contracts/contracts/PilotVerifierRouter.sol) exposes a bytes interface, while the registry invokes structured verifyProof. A new registry integration or independent verification boundary is necessary. Ethereum account and consensus migration remain outside Clearproof's control [E13–E17, E22, E26].

## 3. Evidence Table (Source-Graded)

T1 denotes primary specifications, original research, implementation documentation or firsthand repository observations. Multiple pages from one issuer count as one line of evidence. Standards and papers dated before December 2025 are older than a year and used for foundational claims only. Draft and roadmap status must be refreshed before release. Local dates denote observation of the working tree based on commit a160bbd (2026-12-06), including uncommitted work.

| ID | Claim and verification boundary | Tier | Source | Source date |
|---|---|---|---|---|
| E01 | Final US transition report. Treat federal targets as planning context. Applicability depends on the customer. | T1 | [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) | 2026-10-27 |
| E02 | Dual signatures require all components. NIST calls for analysis of the combination. Same publication as E01. | T1 | [IR 8547 §§3.2.1–2](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) | 2026-10 |
| E03 | ML-KEM standard. Does not specify the Clearproof envelope. | T1 | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | 2024-08-13 |
| E04 | ML-DSA standard. Does not certify an implementation. | T1 | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | 2024-08-13 |
| E05 | Multi-algorithm key establishment and combiner conditions. Check the exact construction with the module provider. | T1 | [SP 800-227 §4.6](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf) | 2025-09-18 |
| E06 | Base HPKE leaves replay, downgrade and recipient key compromise to the protocol. | T1 | [RFC 9180 §§9.7.2–4](https://www.rfc-editor.org/rfc/rfc9180.html) | 2022-02 |
| E07 | KEM 0x647a has 1,216-byte public keys and 1,120-byte encapsulations. Draft expires January 7, 2027. | T1 | [PQ HPKE draft 05](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05) | 2026-07-06 |
| E08 | X25519 plus ML-KEM-768. Check private seed handling separately from public wire compatibility. | T1 | [X-Wing draft 11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) | 2026-09-23 |
| E09 | Backend support required for MLKEM768_X25519. Version date from E10. | T1 | [PyCA 51 HPKE](https://cryptography.io/en/51.0.0/hazmat/primitives/hpke/) | 2026-12-01 |
| E10 | Version provenance. Library availability does not establish module validation. | T1 | [PyCA changelog](https://cryptography.io/en/51.0.0/changelog/) | 2026-12-01 |
| E11 | X.509 composite signing scheme includes an ML-DSA-65 and Ed25519 suite with SHA-512. Restricts key reuse. | T1 | [RFC 10073 §§9.2–3](https://www.rfc-editor.org/rfc/rfc10073.html) | 2026-11 |
| E12 | Explicit counterargument on hybrid cost and maintenance. UK guidance, no US mandate. | T1 | [UK NCSC guidance](https://www.ncsc.gov.uk/paper/next-steps-in-preparing-for-post-quantum-cryptography) | 2024-08-14 |
| E13 | Pairing precompile underlying current verification. | T1 | [EIP-197](https://eips.ethereum.org/EIPS/eip-197) | 2017-02-06 |
| E14 | Page update date. Transactions, commitments and consensus have distinct dependencies. Roadmap dates are projections. | T1 | [Ethereum security roadmap](https://ethereum.org/roadmap/future-proofing/) | 2026-10-23 |
| E15 | Succinct STARK and Groth16 variants are distinct. Historical release used as an architecture example. | T1 | [RISC Zero 3.0.6 receipts](https://docs.rs/risc0-zkvm/3.0.6/risc0_zkvm/enum.InnerReceipt.html) | 2026-07-17 |
| E16 | Interactive IOP construction with a collapsing commitment assumption. The result alone cannot justify a noninteractive deployment. | T1 | [Chiesa et al. v2](https://arxiv.org/abs/2411.05360) | 2025-10-20 |
| E17 | Multi-round Fiat–Shamir security in the quantum random oracle model involves security losses. | T1 | [Don, Fehr and Majenz v3](https://arxiv.org/abs/2003.05207) | 2022-03-07 |
| E18 | Transcript, binding, public key fingerprints and mandatory signature checks inspected. | T1 | [Experiment](../src/crypto/hybrid.py) repo:src/crypto/hybrid.py | 2026-12-13 |
| E19 | Trust selection, transfer limits, key ID, sealing time and chunk bounds. | T1 | [Recipient policy](../src/sar/pilot_envelope.py) repo:src/sar/pilot_envelope.py | 2026-12-13 |
| E20 | One v2 suite and a 32-byte X25519 key decoder. | T1 | [Discovery](../src/protocol/discovery_profile.py) repo:src/protocol/discovery_profile.py | 2026-12-13 |
| E21 | Independent recipient, v2 encryption, 8 MiB bundle and 12 MiB envelope limits. | T1 | [Export](../src/services/evidence_export.py) repo:src/services/evidence_export.py | 2026-12-13 |
| E22 | Calls verifyProof with structured Groth16 inputs. Compare PilotVerifierRouter.sol and PilotGroth16Verifier.sol. | T1 | [Registry](../packages/contracts/contracts/PilotCurrentRegistry.sol) repo:packages/contracts/contracts/PilotCurrentRegistry.sol | 2026-12-13 |
| E23 | Local Python to Node execution. Valid packets only, same operator. | T1 | [Reverse probe](../tests/interop/hybrid-reverse.mjs) repo:tests/interop/hybrid-reverse.mjs | 2026-12-13 |
| E24 | Measured 1,000 cases in this checkout. No production throughput inference. | T1 | [Local benchmark](../src/crypto/__main__.py) repo:src/crypto/__main__.py | 2026-12-13 |
| E25 | Node to Python vector, mutation tests, assessment consistency and benchmark checks. | T1 | [Unit suite](../tests/unit/test_hybrid_crypto.py) repo:tests/unit/test_hybrid_crypto.py | 2026-12-13 |
| E26 | Eight public signals and profile constants. Compare circuits/pilot_compliance.circom. | T1 | [Statement](../src/prover/generated_signals.py) repo:src/prover/generated_signals.py | 2026-12-13 |

## 4. Disconfirming Evidence, Failure Modes & Open Questions

- **The strongest alternative is pure PQ.** A partner with approved native ML-KEM and ML-DSA support may prefer a simpler migration. Requiring both signatures ties availability to both signers. The UK NCSC highlights hybrid maintenance and efficiency costs [E12]. Benchmark that option with the same authorization and custody controls.
- **Static recipient compromise still matters.** Recovering the full long-term recipient key material can expose retained packets. Good rotation cannot confer forward secrecy retrospectively. If compromise of an active endpoint is the primary concern, prioritize isolation, retention limits and recovery procedures [E06, E18].
- **Research results have conditions.** The interactive IOP theorem in E16 and the multi-round transform results in E17 do not establish concrete quantum security for a selected zkVM. No backend has yet reproduced this transfer statement and cost envelope here.
- **[UNVERIFIED]** Partner willingness, true archive retention, hardware support for both component keys, compliance scope, cryptographic review, target concurrency and capacity budgets remain open. No live partner, customer record, production key or blockchain submission was used.

## 5. What Would Change Our Mind (Flip Criteria)

- Choose a pure PQ profile if partners accept it, the required custody controls are available and the hybrid path fails agreed availability or latency budgets without a compensating policy requirement.
- Stop promotion if any peer can downgrade after pinning, revoked keys can authorize new transfers, concurrent retries consume twice, restoration loses historical access or maximum-size inputs fail. Require tests for each failure and independent review of the corrected design.
- Reopen packet design if a final HPKE specification changes identifiers, key derivation or vectors, or if partners require a standardized signature container.
- Promote a proof candidate only after independent review of concrete quantum parameters, statement parity, direct verification and measured acceptance against agreed operational limits. Keep the settlement claim separate.

## 6. Next-Step Handoff

**Direct implementation.** First deliver a synthetic two-peer policy and rotation test harness. Then evaluate bounded transfer and export formats, authenticated retries and KMS restore drills. Use [the draft packet](../specs/experimental-hybrid-v1.md) and [exposure inventory](internal/PQ_EXPOSURE.md) as inputs. Keep the production switch closed until partner tests and external review pass.

Reproduce from a trusted checkout with the Python extras installed. The Node dependencies stay in a temporary directory.

```sh
uv sync --locked --all-extras
.venv/bin/python -m pytest -q tests/unit/test_hybrid_crypto.py
.venv/bin/python -m src.crypto benchmark --cases 1000
d=$(mktemp -d)
npm install --ignore-scripts --prefix "$d" --no-audit --no-fund @hpke/core@1.10.1 @hpke/hybridkem-x-wing@0.7.1
cp tests/interop/hybrid-reverse.mjs "$d/"
node "$d/hybrid-reverse.mjs"
```
