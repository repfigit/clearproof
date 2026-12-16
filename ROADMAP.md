# Roadmap

The next bounded delivery is governed by the [adoption pilot implementation plan](docs/plans/2026-09-05-adoption-pilot-implementation.md), created September 5, 2026. It sequences the current hardening findings, policy simulation, transfer investigations, historical verification and observation onboarding, with separate gates for customer integrations and production assurance. The dated progress snapshots below remain historical context. Current maintenance and backlog reconciliation are tracked in the [October improvements plan](docs/plans/2026-10-05-project-improvements.md).

## Current Status (2026-12-16)

Through January 14, 2027, pause new feature work while prospective partners evaluate synthetic transfers. Continue maintenance, security fixes and fixes for evaluation blockers. Review partner feedback on January 15 before resuming feature work.

- The local adoption pilot (M0–M5, CP-001–CP-018) was merged to `main` on September 7, 2026 (PR #27). The current proof profile is `pilot-transfer-v3` (PR #49, September 25, 2026): eight public signals and production tree depths of 32/20/20 (ADR 0011).
- npm packages and this source checkout, including the Python project, are 0.12.1, checked December 16, 2026. `npmVersion` and `sourceVersion` both report that package version. `@clearproof/circuits` is source-only: no compiled WASM, proving key, or verification key. PyPI publishing stays off until the `PUBLISH_PYPI` repository variable is set.
- Nothing is independently audited. Proving keys are development-only.
- Follow-on gates F1–F5 (external credentials, re-screening, trusted distribution, live paid pilot, production authorization) are all open. None has met its start condition.
- The Phase 0–5 checklists below predate the pilot and have not been reconciled item by item. For implemented capability, trust the plan's execution log and the README.
- **2026-12-01 Sprint 1 runtime upgrade (included in `0.9.0`):** Added migration 29 encrypted PostgreSQL tenant trust profiles (`/pilot/profiles`, `/pilot/profiles/read`), dynamic per-transfer sessions (`/pilot/sessions`, `/pilot/sessions/read`) composed with operator-pinned runtimes (`PILOT_RUNTIME_FACTORY`), optional startup `WalletOwnershipConfig`, unified `CIRCUIT_ARTIFACTS_DIR`/`ZK_ARTIFACTS_DIR` artifact lookup, wired `/metrics` counters, and removed the unused `zk` (`ezkl`/`torch`/`onnx`) extra.
- **2026-12-01 Sprint 2 bilateral interop upgrade (included in `0.9.0`):** Added signed networked HTTP TRP-v3 bilateral protocol & transport (`/pilot/bilateral/send`, `/pilot/bilateral/receive` with `.well-known` HPKE verification, Ed25519 peer auth, HPKE v2 decryption and durable counterparty event ingestion), upgraded gRPC TRISA to carry `pilot-transfer-v3` evidence envelopes with `ConfirmAddress` handler, certificate-derived `KeyExchange.not_after`, and populated `public_key_signature`, and added Ed25519 VP signing/verification to `TAIP10Bridge`.
- **2026-12-01 Sprint 3 audit, KMS & quorum upgrade (included in `0.9.0`):** Added migration 30 PostgreSQL WORM hash-chained encrypted audit ledger (`pilot_worm_audit` with DB-level UPDATE/DELETE trigger), signed SAR-redacted FATF Supervision Best Practices evidence pack export (`/pilot/audit/append`, `/verify`, `/export`) with offline verification, pluggable KMS/HSM `KeyProvider` + `EnvelopeCipher` DEK wrapping/rotation, N-of-M multi-operator sanctions/issuer root quorum & disagreement halt, generalized signed custody webhook adapter, and PostgreSQL-backed 24h transfer velocity in SAR review.
- **2026-12-01 Sprint 4 pure-TS offline verifier & turnkey sandbox (included in `0.9.0`):** Added standalone pure-TypeScript `pilot-transfer-v3` Groth16 verifier (`verifyPilotProof`, `parsePilotPublicSignals`), offline FATF supervisor pack verifier (`verifySupervisorPackOffline`, `verifyWormCheckpointOffline`), and offline TRP-v3 bilateral request/response verifiers in `@clearproof/proof` with Python ↔ TypeScript parity tests, plus pure-Node CLI commands `clearproof verify-pack` and `clearproof sandbox` in `@clearproof/cli`.
- **2026-12-02 100x Sprint 1 zero-glue wiring, KMS, durable API keys & auto-WORM:** Added migration 31 durable PostgreSQL multi-tenant RBAC API keys (`tenant_api_keys`, `/pilot/admin/api-keys` create/list/revoke/rotate) and multi-key `JWT_PUBLIC_KEYS` (`kid`) rotation; wired `VaultTransitKeyProvider` + `KeyProvider`/`EnvelopeCipher` into `RecordCipher` (`CPK1` per-record DEKs with legacy `KeyRing` read compatibility and `rewrap()`); mounted generic signed custody webhook intake (`POST /pilot/custody/{integration_id}`); added declarative startup bootstrapping (`src/api/runtime_bootstrap.py` wired into `src/api/main.py` lifespan for audit signers, custody integrations, bilateral endpoints, and operator runtimes); and wired automatic transactional WORM audit entries across authorization consumption, policy activation, enrollment/revocation, event/custody ingestion, wallet ownership verify/revoke, and API key admin mutations.
- **2026-12-02 100x Sprint 2 dynamic bilateral interop, N-of-M root quorum & sanctions re-screening:** Upgraded `BilateralSenderConfig`/`BilateralReceiverConfig` to dynamic multi-transfer resolution (`scope=None`, `transfers_by_digest`, sync/async `transfer_resolver`, replay guard) and mounted `POST /pilot/bilateral/probe`; added `UnifiedBilateralAdapter` bridging `pilot-transfer-v3` evidence across TRP-v3 HTTP, TRISA gRPC `SecureEnvelope`, and TAIP-10 Ed25519 Verifiable Presentations; wired enforced N-of-M `QuorumRootService` + `POST /pilot/roots/quorum-publish` with fail-closed disagreement halt and WORM auditing (`PILOT_ROOT_QUORUM_POLICIES`); and added continuous `SanctionsRescreeningService` + `POST /pilot/sanctions/rescreen` scanning active enrollments & sessions with optional atomic auto-revocation and WORM delta audit trails.
- **2026-12-02 100x Sprint 3 crypto-agile contracts, on-chain quorum & native CAIP-19 assets:** Added `PilotVerifierRouter.sol` (timelocked, codehash-pinned 8-signal `pilot-transfer-v3` verifier router with retirement grace and emergency kill switch, 100% Istanbul coverage) and `PilotQuorumCheckpoint.sol` (on-chain N-of-M multi-operator root checkpointing with automatic disagreement halt, 100% Istanbul coverage) plus Python reader `src/chain/pilot_quorum.py`; extended CAIP-19 asset validation (`src/protocol/transfer.py`, `src/prover/pilot_projection.py`, `specs/transfer-evidence-v1.md`) to support native EVM gas assets (`eip155:<chain-id>/slip44:60`, projected via EIP-7528 sentinel `0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee`) alongside ERC-20s.
- **2026-12-02 100x Sprint 4 TypeScript SDK v1, Regulator WebCrypto Workbench & docs sync:** Added GET/POST + path-template `requestPilotApi`, 21 typed v0.9/v1.0 pilot client wrappers, and pure-TS offline N-of-M root quorum verification (`verifyRootQuorumOffline`, `reconcileRootQuorumOffline`, `rootKeyId`) to `@clearproof/proof` (100% Vitest coverage); added `pilot-transfer-v3` 8-signal metadata (`listPilotSignals`, `getPilotSignal`) to `@clearproof/content`; upgraded `apps/docs/app/playground` into a three-tab zero-install Regulator Workbench (legacy 16-signal BN254 pairing, `pilot-transfer-v3` 8-signal boundary inspector, and WebCrypto FATF Supervisor Pack offline verifier, 100% Vitest coverage); and reconciled docs drift across `sdk`, `cli`, `quickstart`, and `system-diagram`.
- **2026-12-02 Cycle 2 Sprint 1 multi-worker KMS/replay hardening & operator control plane:** Fixed `ProofJobWorker` (`serve()`) to honor KMS (`load_key_provider_from_env`) and declarative `PILOT_RUNTIME_CONFIG` runtimes (with `select_pilot_backend` native `rapidsnark` auto-selection); added Migration 32 durable PostgreSQL bilateral replay protection (`pilot_bilateral_replay` / `BilateralReplayStore`), declarative `PILOT_BILATERAL_RECEIVERS`, optional `.well-known` discovery on declarative senders, and declarative `PILOT_EVIDENCE_RECIPIENTS`; mounted `POST /pilot/policy/activate`, `POST /pilot/evidence/export`, `GET /pilot/proof/jobs`, `GET /pilot/roots/quorum-status`, and expanded `GET /pilot/readiness/{capability}/{target_id}` across `runtime`, `kms`, `bilateral`, `custody`, and `quorum` capabilities.
- **2026-12-02 Cycle 2 Sprint 2 crypto-agile governed contracts, 8-signal BLS12-381 verifier & quorum publishing:** Added curve-agnostic `IPilotBytesVerifier` / `verifyProofBytes` routing to `PilotVerifierRouter.sol`, shipped an Apache-2.0 8-signal EIP-2537 `PilotGroth16VerifierBLS.sol`, added `PilotGovernedRegistry.sol` wired to `PilotVerifierRouter` + `PilotQuorumCheckpoint` (leaving `PilotCurrentRegistry.sol` untouched, 100% Istanbul coverage across all 4 contracts), added `packages/contracts/scripts/deploy-pilot-governed.ts`, and extended `src/chain/pilot_quorum.py` + `scripts/publish_pilot_sanctions_head.py --target quorum` with operator attestation tx builders.
- **2026-12-02 Cycle 2 Sprint 3 CAIP-19 TS parity & operator-complete `@clearproof/cli`:** Added canonical EVM CAIP-19 ERC-20 + native `slip44:60` helpers (`parseCaip19Asset`, `isNativeEvmAsset`, `assetChainId`, `assetContractBigInt`, `NATIVE_EVM_ASSET_SENTINEL`) and Sprint 1 typed clients (`activatePolicy`, `exportEvidenceBundle`, `listProofJobs`, `getQuorumRootStatus`) to `@clearproof/proof` (100% Vitest coverage); added 6 pure-Node operator CLI command groups (`api-keys`, `quorum`, `bilateral`, `rescreen`, `custody-sign`, `audit`) to `@clearproof/cli` (100% Vitest coverage).
- **2026-12-02 Cycle 2 Sprint 4 live 2-VASP + Vault Compose stack, CI-pinned OpenAPI, Workbench Tab 4 & F5 audit dossier:** Added `compose.demo.yaml` + `docker/api/Dockerfile` (PostgreSQL 18 + Vault Transit + declarative VASP-A & VASP-B), deterministic OpenAPI 3.1 exporter `scripts/export_openapi.py --check` + committed `specs/openapi-pilot-v1.json`, Regulator Workbench Tab 4 (browser WebCrypto N-of-M Root Quorum verifier with operator disagreement halt demo), `docs/audit/AUDIT_READINESS_DOSSIER.md`, and full docs/content topic reconciliation (`contracts`, `api`, `sdk`, `packages/proof/README.md`).

## Positioning

Clearproof is **privacy-focused evidence for regulated crypto transfers**. The same wording leads the README. Regulated firms get transfer-bound proofs, explained policy decisions, recipient-encrypted transfer information, and retained evidence that an independent reviewer can verify offline. PII is collected and spread no further than an obligation requires.

- **The Travel Rule is the regulatory context, not the product.** Transfer-information obligations already exist under FinCEN's funds-transfer rules and FATF R.16. Clearproof helps firms meet them with less PII exposure and better evidence. It does not advocate expanding them. Interoperate with rails firms already use (TRP/OpenVASP, TRISA) rather than replacing them.
- **Describe outcomes as data minimization and assurance, never "anonymity."** A valid proof establishes its encoded statement. It does not establish legal compliance, source truth, counterparty acceptance or settlement.
- **Do not position Clearproof as a generic ZK compliance toolkit.** Several vendors now pitch ZK proofs of "not on a sanctions list." Clearproof's differentiator is the combination of transfer binding, counterparty-encrypted information and offline-verifiable evidence.

The public, contributor-facing priorities are in [docs/ADOPTION_ROADMAP.md](docs/ADOPTION_ROADMAP.md).

## Production Definition

clearproof is production quality when a regulated VASP can run real or shadow-mode transfers with:

- Durable tenant-scoped state for credentials, proofs, revocations, sanctions roots, nullifiers, and audit events
- Counterparty-decryptable encrypted PII with clear key exchange, key IDs, rotation, and decrypt audit
- Off-chain verification equivalent to on-chain verification
- TRP, TRISA, and IVMS101 interoperability
- Signed sanctions/root provenance with stale-data fail-closed behavior
- Audited circuits, contracts, trusted setup, and operational runbooks
- Clear liability boundaries, SLAs, retention policies, and compliance exports

## Regulatory And Ecosystem Anchors

- FATF Travel Rule implementation continues expanding globally, but interoperability and enforcement remain uneven: https://www.fatf-gafi.org/en/publications/Fatfrecommendations/targeted-update-virtual-assets-vasps-2025.html
- **FATF R.16 2025 revisions** expanded scope from "virtual asset transfers" to "payments or value transfers and related messages," broadening coverage to include messaging around transfers and emphasizing supervision/enforcement (93% of jurisdictions now have Travel Rule laws): https://www.fatf-gafi.org/en/publications/Fatfrecommendations/targeted-update-virtual-assets-vasps-2025.html
- **FATF Best Practices on Travel Rule Supervision (2025)** provides guidance on what supervisors expect in examinations: evidence of originator/beneficiary information transmission, sanctions screening, record retrieval, and revocation handling
- EU Travel Rule guidance for funds and crypto-asset transfers applies from 30 December 2024: https://www.eba.europa.eu/publications-and-media/press-releases/eba-issues-travel-rule-guidance-tackle-money-laundering-and-terrorist-financing-transfers-funds-and
- U.S. funds travel rule and recordkeeping concepts remain anchored in FinCEN guidance: https://www.fincen.gov/index.php/resources/statutes-regulations/guidance/funds-travel-regulations-questions-answers
- **Treasury, GENIUS Act §9 report to Congress (March 2026)**: portable credentials using zero-knowledge proofs are named as a way to streamline compliance without over-collection. It notes OFAC does not require any specific screening tool: https://home.treasury.gov/system/files/246/GENIUS-Act-Illicit-Finance-Innovation-Congressional-Report-March-2026.pdf
- **FinCEN/OCC/FDIC FAQs on verifiable digital credentials under the CIP rule (September 8, 2026)**: government-issued credentials can be documentary; private-issuer credentials remain non-documentary and need comparable assurance. This is relevant to F1: https://www.fincen.gov/resources/statutes-regulations/guidance/frequently-asked-questions-regarding-treatment-verifiable
- **FATF Seventh Targeted Update on R.15 (July 2026)**: 83% of respondent jurisdictions have Travel Rule laws, but 60% of those have taken no supervisory or enforcement action. Scrutiny of "anonymity-enhancing" services continues: https://www.fatf-gafi.org/en/publications/Fatfrecommendations/targeted-updated-virtualassets-vasps-2026.html
- TRP is a mature open Travel Rule protocol with VASP implementations: https://www.openvasp.org/trp
- TRISA provides VASP identity, PKI, GDS, and protocol infrastructure: https://www.trisa.io/

## Current Progress Snapshot

**As of 2026-05-05**

| Track | Current status | Progress | Next proof point |
| --- | --- | --- | --- |
| Research/pilot foundation | Mostly implemented | Groth16 circuit, FastAPI gateway, SDK, CLI, contracts, sanctions tree, hybrid payloads, bridge models, docs, and tests are present | Clean hosted sandbox and pilot limitations document |
| Developer adoption | Implemented for a source-checkout demo path | The CLI's legacy demo takes caller-supplied circuit artifacts; no npm package bundles any (corrected 2026-11-11: an earlier version of this row said the CLI used bundled artifacts). Docs include auth headers, SDK README matches exports, on-chain scripts exist | A five-minute hosted quickstart that needs no repo clone |
| Test coverage | Strengthened | Python, Hardhat, package Vitest, docs build, and CLI demo checks pass locally | CI should run the same full suite on every PR |
| Vulnerability cleanup | Partially complete | Non-breaking dependency cleanup done where possible; remaining production audit items require breaking dependency changes | Decide whether to migrate off vulnerable transitive chains or accept short-term risk |
| Production core | Not production-ready | Some auth modes and verification pieces exist, but durable state, tenant isolation, key delivery, and audit durability are not complete. Verifier parity now has a committed test vector enforced in CI (off-chain + on-chain); full registry-check parity remains open | Postgres/Redis-backed tenant-scoped pilot flow |
| Travel Rule interoperability | Prototype level | TRP/TRISA data models and tests exist; full client/server transport, GDS, cert lifecycle, signing, and counterparty workflows remain | Bilateral TRP or TRISA simulator run |
| Security assurance | Pre-audit | Threat areas are known; dev trusted setup and software keys remain blockers | External audit plan plus production trusted setup path |
| Managed platform | Not started | No tenant admin console, SLAs, billing, status page, or managed root service yet | Design-partner pilot environment |
| Business readiness | Strategy defined, not operationalized | ICP, buyer, positioning, pricing direction, and liability concerns are identified | Design partner criteria and pilot success metrics |
| Chain/oracle support | Strong pilot foundation | EVM deploy, relay, deterministic tree, and discovery primitives are implemented | Registry-backed discovery verification and multi-operator root attestation |

Current validation baseline:

- [x] `npm run build`
- [x] `npm run test:ts`
- [x] `npm test -- --quiet`
- [x] `cd packages/contracts && npx hardhat test`
- [x] `cd packages/cli && node dist/index.js demo`

## Phase 0: Current Foundation

**Status: Mostly implemented for pilot use**

This repo already has the technical spine for a pilot:

- [x] FastAPI proof gateway
- [x] Groth16 compliance circuit with 16 public signals
- [x] TypeScript proof SDK and CLI demo
- [x] EVM `ComplianceRegistry`, `VASPRegistry`, `SanctionsOracle`, and `SanctionsRootRelay` (retired and removed with the legacy 16-signal profile, December 2026)
- [x] Deterministic sanctions tree builder with persisted witnesses
- [x] Hybrid payload model with encrypted PII
- [x] TRP/TRISA bridge models and integration tests
- [x] Legacy demo path with caller-supplied development artifacts (`scripts/test_development_circuits.py`); no npm package bundles circuit artifacts
- [x] Auth-aware recipes and on-chain walkthrough scripts
- [x] Focused tests for circuit metadata, CLI artifact resolution, SDK discovery, and docs recipes
- [x] Full local validation baseline passing

Known limitation: this is still a pilot/research foundation. Production readiness depends on durable state, key management, protocol interop, audit durability, governance, and security assurance.

## Phase 1: Production Core

**Target: 0-90 days**

Goal: make the current system credible for a controlled VASP pilot.

- [ ] Replace in-memory credential, proof, revocation, session, nonce, and rate-limit state with durable stores
- [ ] Use Postgres for tenant-scoped credentials, proofs, revocations, sanctions roots, nullifiers, and audit records
- [ ] Use Redis for SIWE nonces, sessions, rate limits, idempotency, and short-lived transfer workflow state
- [ ] Unify credential issuance and proof generation registries so issued credentials survive restart and can be proven reliably
- [ ] Implement tenant model: VASP organization, environments, API keys, users, roles, issuer roots, and allowed counterparties
- [ ] Harden auth: OIDC/JWT, API-key rotation, mTLS option, RBAC, tenant scoping, and admin audit events
- [ ] Mirror on-chain verification rules in `/proof/verify`: roots, expiry, domain binding, transfer binding, active VASP identity, revocation, nullifier, amount tier, jurisdiction, and stale root checks
- [ ] Implement envelope encryption: per-transfer DEK, beneficiary key wrapping, key IDs, rotation, decrypt audit, and explicit failure states
- [ ] Publish a pilot limitations and threat model document

Current progress:

- [x] API-key, JWT, and SIWE auth modes exist
- [x] Startup/runtime docs now show API-key mode correctly
- [ ] Durable tenant state remains the first production engineering milestone
- [ ] Off-chain verifier parity remains incomplete
- [ ] Counterparty key delivery for encrypted PII remains incomplete

Exit gate:

- [ ] A VASP can run issue -> prove -> verify -> send payload -> audit export in a clean environment without repo-specific manual steps

## Phase 2: Travel Rule Interoperability

**Target: 3-6 months**

Goal: make clearproof usable inside real Travel Rule workflows.

- [ ] Implement full TRP client/server flows, including request submission, response handling, error mapping, retries, and advanced workflow decisions
- [ ] Implement TRISA/GDS certificate lifecycle, mTLS, counterparty identity checks, secure envelope signing, and production config
- [ ] Validate IVMS101 payloads, required fields, schema versions, and jurisdiction-specific rule profiles
- [ ] Define public key profiles for discovery and protocols: age/X25519, RSA, mTLS certificates, rotation, and compatibility rules
- [ ] Add VASP discovery trust model: well-known metadata plus optional VASPRegistry verification
- [ ] Add compliance operator UI for transfers, proof status, counterparty reachability, PII encryption/decryption status, root versions, and SAR-review flag
- [ ] Add webhook and event stream integrations for VASP back offices
- [ ] Add regulator/compliance exports: CSV, JSON, signed audit bundles, and evidence packages
- [ ] Provide a hosted sandbox with seeded VASPs, deterministic proofs, and simulated counterparties

Current progress:

- [x] TRP/TRISA bridge models exist
- [x] Integration tests cover current bridge structures
- [ ] Full TRP request/response transport remains incomplete
- [ ] TRISA GDS, mTLS certificate lifecycle, and production signing remain incomplete

Exit gate:

- [ ] Complete one bilateral pilot or simulator run over TRP or TRISA-compatible messaging

## Phase 3: Security And Assurance

**Target: 6-9 months**

Goal: make the platform defensible to security, legal, and compliance teams.

- [ ] External audit of circuits, contracts, API auth, encryption, key handling, and protocol bridges
- [ ] Production trusted setup or documented MPC ceremony for circuit artifacts — **on hold pending ADR 0004.** A benchmark (AIF-86) found that fflonk runs on the existing Circom source with **no phase-2 ceremony at all** and verifies **32% cheaper** than Groth16 (232,646 vs 341,467 gas). AIF-99 live L2 Sepolia receipts keep that ranking (~0.69×) at floor fees. The cost is 20× slower proving (37 s vs 1.8 s), which is a product decision, not a cryptographic one. **Panel path note (2026-10-08):** do not schedule a ceremony yet; do not ship GPL fflonk; freeze circuits (Poseidon-for-BLS + wallet-ownership batch) and gather Apache-fflonk evidence; then choose once. See `docs/adr/0004-fflonk-universal-setup.md` § Panel path note.
- [ ] Signed build pipeline for circuits, verification keys, contracts, sanctions trees, and root updates
- [ ] WORM-style append-only audit log with tamper evidence, retention controls, export, and external anchoring
- [ ] HSM/KMS support for platform keys, tenant keys, signing keys, and oracle operator keys
- [ ] Sanctions feed provenance: source manifests, signatures, freshness SLAs, stale-data fail-closed behavior, dual-control root publishing
- [ ] Incident response runbooks: sanctions-feed failure, root rollback, key compromise, false positive/negative, counterparty outage, and PII decrypt failure
- [ ] SAR anti-tipping-off safeguards in logs, UI, exports, and webhooks

Current progress:

- [x] Circuit signal specification and trusted setup notes exist
- [x] Security docs identify production key and HKDF requirements
- [ ] External audit has not started
- [ ] Production trusted setup has not started — deliberately. Held to the ADR 0004 panel sequenced path (2026-10-08); a ceremony may not be needed if fflonk is chosen after circuit freeze and Apache verifier work.
- [ ] WORM audit log and HSM/KMS support have not started

Exit gate:

- [ ] Audit complete, major findings closed, residual risks documented and accepted

## Phase 4: Managed Platform GA

**Target: 9-12 months**

Goal: sell clearproof as managed compliance infrastructure.

- [ ] Tenant admin console: orgs, users, roles, environments, API keys, webhooks, usage, and audit trails
- [ ] Managed root/oracle service with uptime SLA, root freshness SLA, and status page
- [ ] Production monitoring: proof latency, verification failures, stale roots, decrypt failures, counterparty failures, queue depth, and error budgets
- [ ] Billing and packaging: sandbox, pilot, enterprise managed, self-hosted enterprise
- [ ] Legal/compliance package: DPA, retention policy, subprocessor list, SOC 2 roadmap, security whitepaper, and jurisdictional compliance matrix
- [ ] Customer onboarding playbooks for exchanges, custodians, stablecoin issuers, and crypto payment processors
- [ ] Partner motion with TRP/TRISA vendors, blockchain analytics providers, custody vendors, and compliance consultancies

Current progress:

- [ ] Managed platform work has not started
- [ ] Customer onboarding, billing, and SLA materials have not started
- [ ] Platform operations model has not started

Exit gate:

- [ ] Two paid pilots or production customers handling live or shadow-mode transaction flows

## Phase 5: Platform Expansion

**Target: 12-18 months**

Goal: move from product to ecosystem layer.

- [ ] Multi-jurisdiction policy engine with rule versioning and explainable decisions
- [ ] Sanctions and blockchain analytics provider integrations
- [ ] Counterparty reachability, reputation, and protocol compatibility scoring
- [ ] Self-hosted enterprise distribution with managed control plane
- [ ] Multi-chain proof recording beyond initial EVM deployments
- [ ] Governance model for issuers, roots, revocations, protocol extensions, and emergency halts

Current progress:

- [ ] Expansion work is intentionally deferred until production core and interop are validated with pilots

## Chain And Oracle Track

The previous roadmap focused on chain support and sanctions root propagation. Those items remain useful, but they are not the primary blocker to production platform quality.

### Implemented

- [x] Network config for 10 EVM chains: 5 testnets and 5 mainnets
- [x] `SanctionsRootRelay` adapter contract separating transport from oracle
- [x] Multi-chain deploy script
- [x] Multi-chain relayer script
- [x] GitHub Actions workflow for automated relay
- [x] Deterministic sanctions tree construction
- [x] Canonical address normalization
- [x] Poseidon domain tag 1 for leaf hashing
- [x] Source manifest with SHA-256 hashes of source files
- [x] Versioned build script with published hash
- [x] Test vectors for independent verification
- [x] `--verify` mode to validate existing tree against test vectors
- [x] `VASPRegistry` discovery endpoint field
- [x] `/.well-known/clearproof.json` specification
- [x] SDK well-known discovery resolver with caching
- [x] On-chain proof submission and transfer check scripts for walkthroughs

### Planned

- [ ] Registry-backed verification for discovery metadata
- [ ] `verifyAndRecordBatch()` with soft failures
- [ ] Per-proof batch events for success/failure tracking
- [ ] Batch size cap to stay within block gas limits
- [ ] Evaluate LayerZero v2 and Chainlink CCIP for root propagation
- [ ] Deploy bridge contracts on canonical chain
- [ ] Automated root fan-out to destination chains
- [ ] Multi-operator root attestation with N-of-M threshold
- [ ] Disagreement alerting and halt mechanism
- [ ] Non-EVM support for Solana and Stellar when customer demand justifies it

Protocol fee decision:

- [x] No protocol-level verification fee in `ComplianceRegistry` (retired December 2026)
- [ ] Cover operating costs through managed platform subscriptions, enterprise support, onboarding, and SLA-backed services

Supported EVM networks:

| Testnet | Mainnet |
| --- | --- |
| Sepolia | Ethereum |
| Base Sepolia | Base |
| Arbitrum Sepolia | Arbitrum |
| Polygon Amoy | Polygon |
| Optimism Sepolia | Optimism |

## Business Readiness Track

- [ ] Define ICP: mid-market exchanges, custodians, stablecoin issuers, and crypto payment processors with existing compliance teams
- [ ] Define buyer: Chief Compliance Officer, Head of Financial Crime, Head of Product Compliance, or regulated crypto infrastructure lead
- [ ] Package value proposition: "prove compliance and exchange Travel Rule data with less PII exposure while interoperating with existing VASP rails"
- [ ] Define pricing: managed platform subscription, volume tiers, enterprise self-hosted license, onboarding, SLA, and compliance support
- [ ] Define liability boundaries for sanctions freshness, false negatives, PII decrypt failures, counterparty non-delivery, and audit evidence retention
- [ ] Create design partner criteria and pilot success metrics

## Production Blockers

These must be closed before clearproof is marketed as production compliance software:

- [ ] Durable credential/proof/audit state
- [ ] Counterparty key delivery and decryptability for encrypted PII
- [ ] Off-chain verifier parity with on-chain registry checks
- [ ] Persistent append-only audit log
- [ ] Production auth, RBAC, tenant isolation, and key rotation
- [ ] Signed sanctions provenance and stale-root fail-closed behavior
- [ ] Real TRP/TRISA transport, identity, signing, and certificate lifecycle
- [ ] Circuit audit and production trusted setup
- [ ] Operational runbooks and compliance export evidence
- [ ] Clear governance for issuers, oracle operators, roots, revocations, and emergency halts

## Adding A New EVM Chain

To add a new EVM chain:

1. Add the network to `packages/contracts/scripts/networks.ts`
2. Add the network to `packages/contracts/hardhat.config.ts`
3. Add RPC URL env var to `.env.example`
4. Deploy: `make deploy NETWORK=<name>`
5. Add the chain to `RELAY_NETWORKS` in GitHub Actions variables
6. Verify contracts on the block explorer
