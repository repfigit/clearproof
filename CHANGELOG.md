# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Packages under `packages/` version together with the repository until 1.0.0;
after 1.0.0 each published package (`@clearproof/*`, `clearproof` on PyPI)
maintains its own version line in this file.

## [Unreleased]

### Fixed

- Live sanctions builds use only the OFAC and EU feeds. A hardcoded OFAC list was merged into every
  build, which kept 13 addresses listed after they had left the feeds, including the delisted Tornado
  Cash contracts. The snapshot goes from 142 to 129 unique addresses, with none added, and the pilot
  tree root changes. Each pilot deployment requires separate approval and publication of its sanctions head.
- Sanctions builds fail without writing an artifact when the OFAC SDN feed yields no addresses, even if
  another feed has some. The pilot tree builder also refuses an empty address list.
- `publish_pilot_sanctions_head.py` refuses trees built with `--offline`.

### Changed

- `--offline` sanctions builds use synthetic development addresses instead of real ones.

## [0.12.1] - 2026-12-16

### Changed

- Moved routine dependency checks to a monthly schedule.
- Updated transitive npm dependencies and removed a stale nested PostCSS entry from the lockfile.
- Fixed verifier shutdown after cancellation during worker startup. Added a regression test
  and separated cancellation testing from the short timeout used to test worker expiry.
- Updated the Python lockfile from FastAPI 0.167.0 to 0.168.0.
- Refreshed the OFAC and EU address snapshot and verified the pilot tree.
  The snapshot contains 142 unique addresses, down from 143. Each pilot deployment
  requires separate approval and publication of its sanctions head.

The five npm packages follow the workspace version. The proof profile, CLI behavior
and synthetic evaluation scope are unchanged.

## [0.12.0] - 2026-12-15

Public developer preview for synthetic evaluation. The pilot still uses Groth16 and HPKE v2.
Experimental hybrid packets stay offline. Circuits and contracts await independent audit,
and proving keys remain development-only.

### Added

- Offline `crypto assess` and `crypto benchmark` commands, an experimental signed hybrid HPKE packet for synthetic data and a Node-to-Python interoperability fixture.
- Opt-in paged sanctions screening with encrypted retries, cumulative counts and a final inventory check.
- CLI `evaluate` for offline synthetic exchange benchmarks and `verify-pack --html` for aggregate review.
- `scripts/export_audit_scope.py` to fingerprint tracked audit inputs and compare clean checkouts.
- OpenAPI request schemas for 35 pilot operations, including upload limits and required webhook headers.
  The API continues to authenticate private requests before parsing their bounded bodies.

### Fixed

- Re-screening now accepts up to 4,096 addresses through bounded commitments and reads retained
  sessions containing encrypted authorization information using the canonical JSON decoder.
- The API image now installs Python where the non-root runtime user can start the service.
- Provider-backed record encryption and decryption now run in bounded worker threads during asynchronous
  storage operations. Proof job retries decrypt the original request once.
- PostgreSQL collation tests preserve hostless Unix socket connection settings.

## [0.11.0] - 2026-12-06

Pre-production release across all five `@clearproof/*` npm packages and the Python project. Circuits and contracts remain unaudited with development-only proving keys.

### Changed (breaking)

- **`AUTH_MODE=siwe` requires `SIWE_ALLOWED_ADDRESSES`.** A valid SIWE signature only proves control of some wallet; previously every wallet received the configured `SIWE_TENANT_ID`/`SIWE_ROLES`. Sessions for addresses outside the allowlist are now refused at `/auth/verify` and rejected (HTTP 403) on tenant-scoped routes; an empty allowlist fails closed.
- **The legacy 16-signal profile is removed end to end.** It was unsound against an untrusted prover and no deployment used it. Removed: `circuits/compliance.circom` and its subcircuits; the `ComplianceRegistry`, legacy `Groth16Verifier`, `VerifierRouter`, `VASPRegistry`, `SanctionsOracle`, `SanctionsRootRelay` and `MockVerifier` contracts; the `/proof/generate`, `/proof/verify`, `/credential/*` and `/metrics` routes; SDK `generateProof`, `verifyProof`, the jurisdiction threshold helpers and `LEGACY_PUBLIC_SIGNAL_COUNT`; the CLI `prove`, `verify` and `demo` commands; and the legacy `@clearproof/circuits` export. `CLEARPROOF_ENABLE_LEGACY_API` no longer exists. The Sepolia manifest of the retired demo stays as a historical record.
- **HPKE v2 is the only PII envelope.** The AES-256-GCM v1 `HybridPayload` envelope, `src/sar/encryption.py` (`encrypt_pii`, `decrypt_pii`, `derive_key`) and the `legacy-v1` envelope mode are removed. `HKDF_SALT` and `ALLOW_INSECURE_HKDF_SALT` are no longer read. v1 ciphertext can no longer be decrypted.
- **Bridge helpers for the legacy envelope are removed:** `TRISABridge`, TRISA `build_payload`/`build_envelope`/`parse_hybrid_payload`, TRP `build_trp_request`/`parse_trp_request` and TAIP-10 `build_verifiable_presentation`. `health_only_router` is renamed `router` in `src.api.routes.health`.
- **`scripts/build_sanctions_tree.py` (2.0.0) writes a normalized address list** (`clearproof-sanctions-address-list-v1`: `sorted_addresses`, `address_count`, `address_list_digest`, fetch manifest) instead of a Poseidon tree. `--depth` and `sanctions_test_vectors.json` are gone. `build_pilot_sanctions_tree.py` reads the list; the committed pilot root is unchanged. `sanctions_tree_diff.py` reports `feed_changed` instead of `legacy_changed`.
- **Legacy sanctions relay is removed:** Makefile targets `update-sanctions-oracle`, `relay-sanctions` and `refresh-and-relay-sanctions`, the `sanctions-relay.yml` workflow, and the root npm scripts `compile` and `test:circuits`. The only on-chain sanctions step is the human-confirmed pilot head publication.
- **`verifyPilotProof` fails closed.** `now`, `expectedChainId` and `expectedRegistry` are required (`missing_*` reasons otherwise); the verification key must be a Groth16/bn128 key with 8 public signals (`invalid_vkey_shape`); new optional `expectedVkeySha256` pin (`vkey_mismatch`) and `pilotVerificationKeySha256` helper.
- **v2 wallet-ownership signing needs `expected.siweDomain`.** `walletOwnershipSigningMessage` compares the server's `siwe_domain`/`siwe_resource` with the expected context and rejects control characters and line separators in both.
- **`PilotQuorumCheckpoint.configureQuorum` requires a strict majority** (`threshold * 2 > operators`).
- **`PilotGovernedRegistry` mirrors only for pinned tenant scopes.** An admin must call `setTenantScopes` (and `setSelectorAllowed`) before mirroring; `MirroredReceipt`/`getReceipt` gain both scopes. `verifyAndMirrorBN254` costs about 51k more gas (two new receipt slots).
- **`deploy-pilot-governed` uses the pilot network allowlist**, requires an explicit admin outside local networks and a typed confirmation.
- **`publish_pilot_sanctions_head.py` checks the approval's chain and registry** against `--chain-id` and `--registry-address` (defaults to `--contract`) before any transaction.
- **A rotated key listed in `PII_ROTATED_KEYS` without `PII_KEY_<id>` now stops startup** instead of logging a warning.
- **Startup authentication & proxy hardening:** API lifespan now validates `AUTH_MODE`, required P-256 JWT PEM keys, `API_KEY` (when `DATABASE_URL` is unset), and `RATE_LIMIT_TRUSTED_PROXIES` at boot; Uvicorn launch targets disable default proxy header rewriting via `--no-proxy-headers`.

### Added

- **Post-build legal, license & docs SEO hardening:** Added `THIRD_PARTY_NOTICES.md`, SPDX/REUSE license gate, founder compliance checklist, SSR JSON-LD structured data, per-page Open Graph metadata, AI crawler policy, and noindex guard across `apps/docs`.
- **Architectural decomposition & packaging (`#187`, `#189`, `#193`):** Severed cross-layer import cycles, unified root trust & quorum head storage (`root-quorum`), pinned `pyproject.toml` setuptools package discovery (`include = ["src", "src.*"]`) and Poseidon JSON package data for wheel/outside-checkout installs, and added `POST /pilot/proof/backfill-consumptions` (`TransferConsumptionBackfillService`) for pre-upgrade transfer consumption indexing.
- **Database migrations 33–43:** Durable actor-delegation verification (`actor_delegation_verified`), transfer consumption uniqueness (`pilot_transfer_consumptions`), durable bilateral replay response storage (`pilot_bilateral_replay`), audited publication nonce-slot abandonment, `COLLATE "C"` indexes for ICU/non-C PostgreSQL portability, and rolling-upgrade `broadcast_claimed` compatibility trigger with monotonic `broadcast_attempts` guard.

### Security & Hardening (Full Code Review `#178` & Waves 1–3 Peer Audit `#191`–`#196`)

- **Delegation, provenance & WORM audit integrity (`#191`):** Bound `tenant:admin` API key delegation to `Principal.delegable_actors` (fail-closed for legacy rows), enforced signed-provider `EventAuthority.methods` provenance separation on `/pilot/events/ingest`, moved bilateral `EventAuthority` authorization ahead of outbound peer HTTP POST, reserved all 14 system WORM `event_type`s with `entry_origin` enforcement across Python/SDK/browser verifiers, and paginated `WormAuditLedger.verify_chain()` across full ledgers (>5,000 entries).
- **On-chain quorum & durable bilateral recovery (`#192`):** Bound `PilotQuorumCheckpoint.sol` pending `proposalKey` and `_lateAttestation()` to `input.expectedRevision` (preventing cross-revision vote reuse) and hardened `BilateralReceiverService`/`BilateralSenderService` with auth-before-replay/resolver checks, persisted signed ack recovery across retries, and atomic claim+ingest transactions.
- **Upgrades & chain-bound wallet probes (`#193`):** Fail-closed transfer consumption replay guard with 3-format authenticated backfill, legacy quorum head fallback with storage-enforced canonical adoption, startup `eth_chainId` verification, and single-`eth_call` deployless EVM probes (`ChainBoundCodeProbe`, `ChainBoundERC1271Probe`, `ChainBoundERC6492Probe`) binding `block.chainid` atomically.
- **Supervisor packs, commit clock & offline verifier parity (`#194`):** Allowlisted supervisor export metadata with CSV formula neutralization, commit-time clock revalidation including `information_approval`, streaming 64 KiB cap and total deadline on bilateral peer responses, full `pilot-transfer-v3` signal validation in bilateral receivers, TypeScript/browser `RootSnapshot` parity, bounded clock-skew tolerance on peer `responded_at`, and atomic idempotency replay before `ReplayConflict`.
- **Pipelines, KMS resilience & deployments (`#195`):** Distinct `KeyProviderUnavailableError` deferral without burning proof-job attempts, post-`FOR UPDATE` DB clock sampling in `finish()`/`heartbeat()`, non-destructive multi-conflict quorum halts, verified quorum publication confirmation, real XML parsing in `fetch_eu_sanctions_xml()`, atomic pre-broadcast deployment manifests, retry-stable custody digests & collision-free Fireblocks stream sequencing, and block-pinned `read_quorum_checkpoint()`.
- **Operations parity, workers, readiness & CI (`#196`):** Rolling-update `can_claim` worker filtering with batched scan cursor (preserving cursor across concurrency caps and deferring stuck head candidates), dynamic target resolution without `proof:inspect`, artifact/binary SHA-256 & tenant-bound bilateral readiness probes, shared `kms_request_deadline` with bounded thread pool and deduplicated Vault probes, `Sanctions-Base-SHA` trailer & digest pinning across `sanctions-update.yml` and `ci.yml` (`pull_request` + `merge_group`), build-fingerprinted `.complete` cache invalidation in `docker/pilot/run-pilot.sh`, and overflow-shedding rate limiting (in-memory & PostgreSQL) without evicting unexpired buckets.
- **Full review hardening (`#178`):** `tenant:admin` role/issuer delegation bounds, supervisor pack `checkpoint_range_mismatch` rejection, `@clearproof/content` path-traversal rejection, `PilotGovernedRegistry` quorum expiry & `evaluated_at` bounds, strict 40-hex sanctions normalization (fixing Garantex entry) and fail-closed `build_pilot_sanctions_tree.py` drop guards, 1 MiB pre-routing body limit, nonce-bound `content_tag`, signed `issued_at` quorum validity checks, docs CSP, CI `CLEARPROOF_FAIL_ON_SKIP`, digest-pinned Docker base images, and release-tag/CI-status enforcement in `release.yml`.

## [0.10.0] - 2026-12-03

Pre-production release across all five `@clearproof/*` npm packages and the Python project. Circuits and contracts remain unaudited with development-only proving keys.

### Added

- **Declarative zero-glue runtime, KMS & durable API keys:** Migration 31 durable multi-tenant RBAC API keys (`tenant_api_keys`, `/pilot/admin/api-keys` create/list/revoke/rotate) and multi-key `JWT_PUBLIC_KEYS` (`kid`) rotation; `VaultTransitKeyProvider` + `KeyProvider`/`EnvelopeCipher` (`CPK1` per-record DEKs with legacy `KeyRing` read compatibility and `rewrap()`); declarative startup bootstrap (`src/api/runtime_bootstrap.py` for audit signers, custody webhooks, bilateral senders/receivers, evidence recipients, root quorum policies, and operator runtimes); automatic transactional WORM audit entries across state-mutating pilot flows; live 2-VASP + HashiCorp Vault Transit `compose.demo.yaml` and `docker/api/Dockerfile`.
- **Multi-worker replay hardening & operator control plane:** Migration 32 durable PostgreSQL bilateral replay guard (`pilot_bilateral_replay` / `BilateralReplayStore`) across worker restarts; KMS + declarative runtime support and `select_pilot_backend` native `rapidsnark` auto-selection in `ProofJobWorker`; mounted `POST /pilot/policy/activate`, `POST /pilot/evidence/export`, `GET /pilot/proof/jobs`, `GET /pilot/roots/quorum-status`, `POST /pilot/bilateral/probe`, `POST /pilot/custody/{integration_id}`, `POST /pilot/roots/quorum-publish`, `POST /pilot/sanctions/rescreen`, and expanded `GET /pilot/readiness/{capability}/{target_id}` (`runtime`, `kms`, `bilateral`, `custody`, `quorum`); `UnifiedBilateralAdapter` bridging `pilot-transfer-v3` evidence across TRP-v3 HTTP, TRISA gRPC, and TAIP-10 Ed25519 VPs.
- **Crypto-agile contracts, 8-signal BLS12-381 verifier & on-chain root quorum (`@clearproof/contracts`):** `PilotVerifierRouter` (timelocked, codehash-pinned 8-signal router supporting both BN254 `IPilotGroth16Verifier` and curve-agnostic `IPilotBytesVerifier`), Apache-2.0 8-signal EIP-2537 `PilotGroth16VerifierBLS`, `PilotQuorumCheckpoint` (on-chain N-of-M root checkpointing with automatic disagreement halt), `PilotGovernedRegistry` (wired to `PilotVerifierRouter` + `PilotQuorumCheckpoint`, leaving `PilotCurrentRegistry` untouched), `packages/contracts/scripts/deploy-pilot-governed.ts`, and `src/chain/pilot_quorum.py` + `scripts/publish_pilot_sanctions_head.py --target quorum`.
- **Native EVM CAIP-19 assets, full typed SDK & pure-Node operator CLI (`@clearproof/proof`, `@clearproof/cli`):** Native EVM gas asset support (`eip155:<chain-id>/slip44:60`, EIP-7528 sentinel `0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee`) in Python and TypeScript (`parseCaip19Asset`, `isNativeEvmAsset`, `assetChainId`, `assetContractBigInt`, `NATIVE_EVM_ASSET_SENTINEL`); `requestPilotApi` + 25 typed control-plane clients covering all 50 `/pilot/*` and `/wallet/ownership/*` routes; pure-TS offline N-of-M root quorum verification (`verifyRootQuorumOffline`, `reconcileRootQuorumOffline`, `rootKeyId`); 6 pure-Node operator CLI command groups (`api-keys`, `quorum`, `bilateral`, `rescreen`, `custody-sign`, `audit`).
- **Docs, OpenAPI & Regulator Workbench (`@clearproof/content`, `apps/docs`):** Deterministic OpenAPI 3.1 exporter (`scripts/export_openapi.py --check`, `specs/openapi-pilot-v1.json`); `pilot-transfer-v3` 8-signal metadata (`listPilotSignals`, `getPilotSignal`); 4-tab browser WebCrypto Regulator Workbench (`/playground`: legacy 16-signal pairing, `pilot-transfer-v3` 8-signal inspector, FATF supervisor pack verifier, and N-of-M root quorum verifier with disagreement halt demo); `docs/audit/AUDIT_READINESS_DOSSIER.md`; explainers `UP-EX-016` (#169) and `UP-EX-017` (#173).

### Fixed

- `AUTH_MODE=api-key` accepts `Authorization: Bearer <api-key>` fallback alongside `X-API-Key` for seamless `@clearproof/proof` SDK and `@clearproof/cli` parity.

## [0.9.0] - 2026-12-01

Pre-production release across all five `@clearproof/*` npm packages and the Python project. Circuits and contracts remain unaudited with development-only proving keys.

### Added

- **Pure-TypeScript offline verifiers (`@clearproof/proof`):** Standalone `verifyPilotProof`, `parsePilotPublicSignals`, offline FATF supervisor pack verifier (`verifySupervisorPackOffline`, `verifyWormCheckpointOffline`), and offline TRP-v3 bilateral request/response verifiers with Python ↔ TypeScript parity tests.
- **Turnkey pure-Node CLI commands (`@clearproof/cli`):** `clearproof verify-pack` and `clearproof sandbox` for zero-Python/zero-Postgres local evaluation and offline evidence inspection.
- **Networked bilateral interop:** Signed HTTP TRP-v3 bilateral protocol & transport (`/pilot/bilateral/send`, `/pilot/bilateral/receive` with `.well-known` HPKE verification, Ed25519 peer auth, HPKE v2 decryption, and durable counterparty event ingestion), upgraded gRPC TRISA v3 carrying `pilot-transfer-v3` evidence envelopes (`ConfirmAddress`, certificate-derived `KeyExchange.not_after`, populated `public_key_signature`), and Ed25519 VP signing/verification in `TAIP10Bridge`.
- **WORM audit ledger, KMS & root quorum:** PostgreSQL hash-chained WORM encrypted audit ledger (`pilot_worm_audit` with DB-level UPDATE/DELETE immutability trigger, migration 30), signed SAR-redacted FATF Supervision Best Practices evidence pack export (`/pilot/audit/append`, `/verify`, `/export`), pluggable KMS/HSM `KeyProvider` + `EnvelopeCipher` DEK wrapping/rotation, N-of-M multi-operator sanctions/issuer root quorum & disagreement halt, generalized signed custody webhook adapter, and PostgreSQL-backed 24h transfer velocity in SAR review.
- **Dynamic trust profiles & transfer sessions:** Migration 29 encrypted PostgreSQL tenant trust profiles (`/pilot/profiles`, `/pilot/profiles/read`), dynamic per-transfer sessions (`/pilot/sessions`, `/pilot/sessions/read`) composed with operator-pinned runtimes (`PILOT_RUNTIME_FACTORY`), unified `CIRCUIT_ARTIFACTS_DIR`/`ZK_ARTIFACTS_DIR` lookup, and wired `/metrics` counters.
- **Docs site (`apps/docs`):** Static OpenGraph & Twitter 1200×630 PNG social cards (`/opengraph-image`, `/twitter-image`) and zero-install in-browser BN254 Groth16 proof tamper verifier (`/playground`, PR #176), plus `UP-2026-008` release notes (PR #172).

### Changed

- Removed the unused `zk` (`ezkl`/`torch`/`onnx`) optional Python extra.
- Updated `npm` dev dependencies (`#174`) and `uv` dependencies (`#175`).

### Fixed

- Made WORM migration idempotent, guarded `FakeDatabase.is_ready`, skipped TS parity test when `dist/` is absent, and ensured 100% combined Python branch coverage across `proof_jobs` and `worm_audit`.

## [0.8.0] - 2026-11-30

Pre-production release across all five `@clearproof/*` npm packages and the Python project. Circuits and contracts remain unaudited with development-only proving keys.

### Added

- Persisted incremental Poseidon issuance Merkle tree in PostgreSQL (`src/storage/merkle.py`, PR #161), removing the previous 1,024-enrollment rebuild ceiling.
- Optional native C Poseidon BN254 accelerator (`src/registry/_poseidon_native.c`, `scripts/build_native_poseidon.py`, PR #162) with thread-safe RWLock protection, heap-allocated uncached scratch buffer, bit-exact Python fallback, and Docker build integration (`docker/pilot/Dockerfile`).
- Pre-audit circuit profile freeze with BLS12-381 Poseidon (`circuits/lib/poseidon_bls12381.circom`, `circuits/wallet_ownership_credential_bls12381.circom`, PR #163) and fflonk `pilot-transfer-v3` benchmark & updated L2 cost model (PR #160).
- PostgreSQL-backed rate-limit buckets, SIWE nonces and SIWE sessions (`src/storage/api_state.py`, PRs #159, #165), trusted-proxy client IP extraction (`RATE_LIMIT_TRUSTED_PROXIES`, PR #154), and SIWE tenant-principal binding (`SIWE_TENANT_ID`, `SIWE_ROLES`, `SIWE_ISSUER_DIDS`, PR #166).
- `PII_MASTER_KEY_VERSION`, `PII_MASTER_KEY_ACTIVATED_AT` and `PII_KEY_<vid>_ACTIVATED_AT` in `src/storage/keyring.py` for clean v1 key rotation and restart-safe key TTLs (PR #170).
- Baseline HTTP security headers middleware on the FastAPI app (`src/api/main.py`) and response security headers on the docs site (`apps/docs/next.config.mjs`) (PR #170).

- `PAIRING_PROCESS_LIMIT` (validated decimal 1..32, default 2): bounds the shared read-only pairing worker pool per Python process. A bad value fails startup. See `.env.example`.
- `packages/contracts/scripts/deploy-pilot.ts` (`make deploy-pilot NETWORK=<x>`): a restartable deploy script for `PilotGroth16Verifier`, `PilotCurrentRegistry` and `PilotRootCheckpoint`. It runs only on local Hardhat networks and networks marked `testnet: true` in `scripts/networks.ts`, with no mainnet override, because the verifier's keys are `development-unapproved`. Admin addresses are explicit, the verification key comes from a bundle matching an operator-supplied manifest digest, and a typed confirmation precedes any transaction. It writes `deployments/<network>-pilot.json` and, on a rerun, resumes or verifies that manifest against on-chain code instead of redeploying. No pilot deployment has been made or recorded.
- `compose.pilot.yaml` and `docker/pilot/`: a development-only image that packages Node 24, Python 3.12, PostgreSQL 18 and the SHA-256-pinned Circom 2.2.2, then runs the documented development-circuit build and complete pilot acceptance with one command. It publishes no ports and is not an API deployment. See `docs/operations/pilot-container.md`.
- `PILOT_INSPECTION_FACTORY` and `PILOT_AUTHORIZATION_FACTORY`: operator-owned `module:callable` factories that provision the current-profile inspection and authorization targets at API startup (`src/api/target_configuration.py`). Previously nothing outside tests could set `app.state.pilot_inspection_targets` or `pilot_authorization_targets`, so those routes always answered 503 on a stock app. A factory that is set but fails to load stops startup.
- Live AIF-99 L2 verify-cost receipts for Groth16 vs fflonk on Base Sepolia, Arbitrum Sepolia and Optimism Sepolia (`packages/contracts/scripts/ops/measure-l2-verify-cost.ts`, `deployments/*-sepolia-l2-verify-cost.json`). At current testnet fee floors fflonk remains ~0.69× Groth16 total cost; L1/DA fee is ~2× but negligible as a share of total.
- ADR 0004 **Panel path note (2026-10-08):** sequenced path — no production ceremony yet, no GPL fflonk ship; freeze circuits and gather fflonk evidence, then choose once. Cross-linked from `CEREMONY_RUNBOOK.md` and `FFLONK_BENCHMARK.md`.
- Wallet-ownership attestation extensions (AIF-87, #127), source checkout only and unaudited. With `PILOT_SIWE_DOMAIN` set, challenges are `clearproof-wallet-challenge-v2` records whose signing text is a deterministic EIP-4361 (SIWE) message. With `WALLET_OWNERSHIP_RPC_URL` set, verification records the wallet's EIP-7702 delegation status, re-checks it on status and extension reads, and `POST /wallet/ownership/delegation-check` forces a check; a delegated wallet pauses eligibility for review. Contract wallets are verified through ERC-1271, or ERC-6492 for undeployed accounts. `GET /wallet/ownership/evidence/{attestation_id}` returns an evidence export, and `POST /credential/issue` accepts an optional `wallet_ownership_attestation_id`. `walletOwnershipSigningMessage` in `@clearproof/proof` returns the SIWE message for v2 challenges. See `docs/internal/WALLET_OWNERSHIP.md`.
- `@clearproof/proof` exports `siweWalletOwnershipMessage` and the types `WalletOwnershipChallengeV2` and `AnyWalletOwnershipChallenge` from the package root. The types were already part of the `walletOwnershipSigningMessage` signature but could not be imported, because the `exports` map blocks subpaths. `toChecksumAddress` stays internal.
- `packages/content` tests fail when a recipe or topic names a repository path that does not exist, uses a signer variable other than `DEPLOYER_PRIVATE_KEY`, or has a runnable step that changes directory for later steps.

### Fixed

- `PilotGroth16Verifier` stores its fixed verification key coordinates in `immutable` uint256 state variables instead of contract storage, eliminating 32 cold SLOADs per verification while preserving exact ABI, commitment and calldata/signal bounds (PR #170).
- `PilotPairingVerifier` retires and reaps reused idle Node workers on timeout, cancellation or runtime error, and loads the pinned verification key once at worker startup instead of re-piping it on every call (PR #170).
- `PilotNativeProver` caches kernel-sealed immutable `memfd` snapshots across `prove()` calls and reuses the pooled `PilotPairingVerifier` instead of spawning an extra Node verification subprocess (PR #170).
- `@clearproof/proof` `verifyProof()` enforces `expectedJurisdiction` mismatches in `valid`, `isCompliant`, `sarReviewFlag` and `rejectionReasons` (`jurisdiction_mismatch`) (PR #170).
- Authenticated pilot and wallet routes use `PrincipalRateLimiter` for per-principal isolation behind shared proxies, and `hpke_envelope.open_envelope()` verifies `kid` against the derived recipient public key and enforces constant-time `expected_aad` binding (PR #170).
- `src/storage/keyring.py` applies full entropy/length validation to rotated `PII_KEY_<vid>` entries (PR #170).
- Wallet ownership verification eliminates ERC-6492 forgery paths and fixes EIP-7702 delegation parsing/status (PR #153); Groth16 pairing and wallet RPC probes run outside `PilotStore` advisory locks (PR #158); `RecordCipher`, auth/event/Fireblocks/wallet configs and `AsyncWeb3` lifecycle are initialized once in FastAPI lifespan (PRs #155, #156, #167).
- Replaced dead OFAC consolidated CSV with the SLS `CONS_ADVANCED.XML` fetcher and fixed legacy sanctions tree depth to match the circuit depth 20 (PRs #146, #147).
- `PilotPairingVerifier` writes the pinned bundle once at construction instead of a ~2 MB temporary directory per verification, and verifies through long-lived pooled Node workers (readiness handshake, reuse after success, retire-and-respawn after timeout, cancellation or runtime failure). Fail-closed pin, symlink, size and hash checks are unchanged, cancellation still owns child cleanup, and a garbage-collected verifier reaps its workers. Saturating the pool still raises `PairingCapacityExceeded` without spawning.
- `GET /.well-known/clearproof.json` derives the X25519 public key once at startup (`app.state.hpke_public_key`) and serves the cache; rotation invalidates it on change instead of re-deriving per request.
- The legacy deploy scripts (`make deploy`, `deploy.ts`, `deploy-multichain.ts`) refuse any chain that is not a local Hardhat chain or a `testnet: true` entry of `networks.ts`. They previously would deploy the development-key legacy verifier to a mainnet with no check or prompt.
- Legacy `/credential/*` routes are bound to the caller's tenant and issuer scope. `POST /credential/issue` requires `credential:issue` for the exact `issuer_did`; `POST /credential/revoke` requires the owning tenant and `credential:revoke` for the credential's issuer; `GET /credential/{id}` answers only the owning tenant. A credential owned by another tenant is reported as not found. Previously any authenticated caller could read or revoke any credential and issue under any issuer DID. Local API-key deployments that issue legacy credentials must list their issuer DIDs in `API_KEY_ISSUER_DIDS`.
- The daily sanctions workflow now detects a rebuilt tree. `artifacts/` is ignored, so its `git diff` check always reported "unchanged", the review PR was never opened and the leaf-count floor read a key the artifact does not have. `scripts/sanctions_tree_diff.py` compares tree roots with the copies committed on `main`, enforces the 50% floor, and the workflow commits both the legacy and the pilot tree to one rolling review branch.
- `Groth16VerifierBLS` (the ADR 0002 benchmark verifier) rejects public signals at or above the BLS12-381 scalar field order, proof points at infinity, and a non-canonical y on A. The earlier template accepted `s + r` in place of a signal `s`. The Sepolia benchmark deployment at `0x76C2A87cd054a29642439ceCF2096bD62F17c090` predates the fix.

- `clearproof recipes <name> --run` runs all steps of a recipe in one `bash` session, so `cd` and `export` carry over to later steps. Before, each step was started without a shell and any step beginning with `cd` or `export` failed. Steps still run only with `--run` and only after a per-step confirmation, and keep the 60-second limit; a step that passes the limit is now killed together with the processes it started. Steps get no terminal input. Input that closes before an answer is treated as no consent and stops the run.
- Recipes and the troubleshooting topic no longer reference files that do not exist (`scripts/verify-etherscan.ts`, `scripts/relay_sanctions_root.py`, `scripts/check-oracle-staleness.ts`, a `deployments/sepolia/` directory) or the `PRIVATE_KEY` variable. They use `make update-sanctions-oracle`, `DEPLOYER_PRIVATE_KEY` and `deployments/sepolia.json`. The deploy recipe sets `CLEARPROOF_DEPLOYMENTS_DIR` so it does not overwrite the committed historical Sepolia record. On-chain recipes are labeled as the legacy 16-signal path.
- Documentation corrections: the quickstart no longer says npm 0.7.2 matches a `main` checkout; `ROADMAP.md` no longer says the CLI uses bundled circuit artifacts; `docs/internal/CIRCUIT_TRUSTED_SETUP.md` covers both profiles with their signal and constraint counts; `scripts/compile_circuits.sh` and `scripts/AGENTS.md` no longer say the Hermez powers-of-tau file is the one CI uses (CI uses the PSE `ppot_0080_17.ptau`); `specs/transfer-evidence-v1.md` points at the v3 statement.

### Changed

- The Circomspect gate (`scripts/circuit_lint.sh`) analyzes every `pilot-transfer-v3` Circom file, including the generated ones; it previously covered only the legacy circuits and the staged wallet-ownership circuit. The 14 pilot findings are reviewed false positives and are allowlisted per file with an exact count, so a new instance of the same warning type fails the gate. No circuit source changed.
- Repfigit-loop trace files are no longer tracked; they were already ignored.
- `CEREMONY_RUNBOOK.md` targets BLS12-381. A pinned multi-party BLS12-381 phase-1 file and the Poseidon re-parameterization are pre-ceremony gates, and the verifier is exported with `scripts/generate_verifier_bls.mjs`.

- The quickstart, the CLI and SDK docs pages and the package READMEs lead with the current `pilot-transfer-v3` profile and label the 16-signal path as a legacy demo. The CLI help text labels `prove`, `verify`, `demo` and `explain` as legacy, and `doctor` states that it needs `--python` and a source checkout. Commands and behaviour are unchanged. The `@clearproof/proof`, `@clearproof/cli` and `@clearproof/contracts` package descriptions state their scope.
- `@clearproof/contracts` no longer packs the test-only contracts `MockVerifier`, `MockPilotVerifier` and `PairingHarness` or their artifacts. Nothing in the published packages uses them. The published 0.7.2 tarball still contains them. The README gains a section on the pilot contracts, which are not deployed anywhere.
- The July 20, 2026 Sepolia manifest is labeled as a historical legacy deployment. It is not a deployment of the 0.7.2 contracts.
- ADR 0002 is DECIDED for BLS12-381 after the Sepolia confirmation of `Groth16VerifierBLS` at `0x76C2A87cd054a29642439ceCF2096bD62F17c090`. That verifier is a development benchmark, not a production deployment.
- Release versions must match. Until 1.0.0 the workspace packages, the Python project, direct `@clearproof/*` dependency ranges, and `PROJECT_STATUS.npmVersion` and `sourceVersion` are one version. `tests/unit/test_release_versions.py` rejects a mismatch.

## [0.7.2] - 2026-10-07

Patch release. Circuits, contracts and the `pilot-transfer-v3` profile are unchanged.

### Fixed

- `@clearproof/content` reports `npmVersion` and `sourceVersion` as this package's version, `0.7.2`. The published `0.7.1` tarball still contains `npmVersion` `0.7.0`, and the published `0.7.0` tarball still contains `npmVersion` `0.6.0`. npm does not allow those tarballs to be replaced.

## [0.7.1] - 2026-10-07

Patch release. Circuits, contracts and the `pilot-transfer-v3` profile are unchanged.

### Fixed

- `@clearproof/content@0.7.0` was packed from tag `v0.7.0` before the registry check, so its `PROJECT_STATUS.npmVersion` still said `0.6.0`. This release packs the verified npm release `0.7.0`. `sourceVersion` for this checkout is `0.7.1`. The npm registry listed all five packages at `0.7.1` on October 7, 2026. The packed content tarball keeps `npmVersion` `0.7.0`; the source checkout records `0.7.1` after that check.

### Deployment

- No contracts are deployed. The only committed deployment remains `packages/contracts/deployments/sepolia.json` from July 20, 2026. That record has legacy verifier, registry, oracle, VASP registry and relay addresses. It has no `PilotCurrentRegistry`, `PilotRootCheckpoint` or `VerifierRouter`, so `scripts/redeploy-verifier.ts` does not apply to it. A later deployment needs an authorized funded signer. This environment has no `DEPLOYER_PRIVATE_KEY` and no repository secret for one.

## [0.7.0] - 2026-10-06

All five packages move to 0.7.0. Pre-production: nothing is independently audited, and keys remain development-only. The pilot contract ABIs and events change, so existing `PilotCurrentRegistry` / `PilotRootCheckpoint` deployments do not match this release. The legacy `VerifierRouter` / `ComplianceRegistry` also change: existing legacy deployments need the replacement command rather than an in-place upgrade.

### Breaking

- **`@clearproof/proof`:** `VerifyResult.sarReviewFlag` is now `boolean | null`, and `isCompliant` / `sarReviewFlag` are only meaningful for a valid proof (`false` / `null` otherwise). Wrong-length or malformed public signals return `valid: false` instead of throwing.
- **Node ≥20** for `@clearproof/proof` and **Node ≥22.12** for `@clearproof/cli` (its `commander` 15 and `chalk` 6 dependencies require it; Node 20 is end-of-life). Packages declare `exports` maps, so deep imports of `dist/*` are no longer supported.
- **Pilot contracts:** `PilotCurrentRegistry` and `PilotRootCheckpoint` change events, add pause and two-step admin, and the checkpoint stores a publisher epoch. A zero admin reverts with `AccessControlInvalidDefaultAdmin`.
- **Python API / bridges (source checkout):** `DOMAIN_CONTRACT_HASH` written as bare hex needs a `0x` prefix; the gRPC TRISA server rejects unsealed envelopes and requires a `transfer_handler`.
- **API startup requires `HKDF_SALT`.** A missing or empty salt now blocks startup instead of warning and falling back to the historical default. Exactly `ALLOW_INSECURE_HKDF_SALT=1` allows that default for disposable local tests and demos only. To keep retained legacy (v1) ciphertext readable, configure the salt it was written with; changing the salt does not migrate ciphertext. See `docs/operations/legacy-encryption-migration.md`.
- **Legacy verifier governance (`VerifierRouter`, `ComplianceRegistry`):**
  - `setVerifierSelector` now only schedules a default change. `activateVerifierSelector` applies it after the timelock, and `cancelVerifierSelection` withdraws it.
  - `updateTimelock` now schedules, and `completeTimelockUpdate` applies.
  - Selectors are reserved permanently, and runtime code is pinned (`VerifierCodeChanged`).
  - Registration and retirement are both delayed. A retired former default stays usable for 24 hours (`RETIREMENT_GRACE`) through `verifyAndRecordWithSelector`, with the same domain, root, threshold, sender, revocation, expiry and replay checks. `disableVerifier` remains an immediate emergency stop.
  - Scripts that expected an immediate swap must use the new two-step calls.

### Security

- **Explicit HKDF salt** for legacy PII key derivation (see Breaking). Configured salts keep their existing UTF-8 byte encoding, and compatibility tests confirm historical ciphertext still decrypts under the original salt.
- **Legacy verifier swaps and retirement are timelocked and code-pinned** (see Breaking), so a compromised or hurried admin can't silently rebind a selector or cut off older proofs at once.
- **Legacy `/proof/generate` binds the proof to the credential holder.** The request wallet and jurisdiction must match the credential (403 otherwise), and the stored record uses the credential's wallet. Unknown issuers return 422 instead of 500, and the issuer registry is injectable through `app.state.issuer_registry`.
- **Legacy `/proof/verify` rejects non-compliant, expired and stale-root proofs** (`not_compliant`, `proof_expired`, `sanctions_root_stale`, `issuer_root_stale`), and validates signal count and format before running snarkjs (400 on malformed input).
- **Idempotency keys are scoped to the authenticated principal and a request fingerprint**; nullifier collisions fail before proving. Optional `transfer_nonce` lets identical transfers coexist.
- **Rate limiting keys on the authenticated principal** (or a hash of API key + client IP), no longer on raw unvalidated headers, and evicts idle windows.
- **TRISA/TRP bridges carry the HPKE v2 envelope**, so beneficiaries can decrypt the default encryption mode. The gRPC TRISA server rejects unsealed envelopes and no longer auto-accepts transfers without a configured handler.
- **Pilot contracts:** `PilotCurrentRegistry` and `PilotRootCheckpoint` gain a global pause, two-step admin transfer (`AccessControlDefaultAdminRules`, 2-day delay) and, for the checkpoint, per-tenant publisher epochs. Events now carry enough data to rebuild root history from logs.

### Added

- Pilot sanctions-root pipeline: `scripts/build_pilot_sanctions_tree.py` (with `--verify` for auditors) and human-confirmed `scripts/publish_pilot_sanctions_head.py`, plus `make build-pilot-sanctions-tree` / `verify-pilot-sanctions-tree` / `publish-pilot-sanctions-head`.
- Static cross-layer signal-contract tests (`tests/unit/test_pilot_signal_contract.py`, `packages/proof/test/signal-order.test.ts`).
- CI `lint` job (ruff check + format), Dependabot, pre-commit config, Python 3.11 test run.
- **Durable pilot proving jobs.** `POST /pilot/proof/jobs` returns `202` after encrypted admission to PostgreSQL. `GET /pilot/proof/jobs/{job_id}`, `POST .../cancel` and `POST .../retry` act on jobs the caller owns.
  - A separately supervised Linux worker (`uv run python -m src.prover.proof_job_worker`) does the proving. The API process never starts proving subprocesses.
  - Jobs have global and per-tenant admission limits, fenced 30-second leases, bounded attempts and their original deadlines.
  - The worker rechecks enrollment, policy and approved roots before proving and again before publishing. Retrieval withholds results that are no longer current.
  - Generating a proof never consumes an authorization.
  - Targets come from operator code named by `PILOT_PROVING_FACTORY`. See `docs/operations/pilot-proving-jobs.md`. The legacy synchronous `POST /proof/generate` is unchanged.
- **Optional pinned native prover (Linux).** `select_pilot_backend` uses an operator-pinned binary from `CLEARPROOF_RAPIDSNARK_BIN`, or one found on `PATH`, and falls back to the JavaScript prover when no binary or pin is available.
  - On the development benchmark it measured a 1.05 s median prove time versus 4.91 s for snarkjs on the same four cores.
  - Invalid configuration or invalid native results fail closed.
  - Private intermediates stay in anonymous memory, and child processes are sandboxed (no core dumps, parent-death signal, CPU and file-size limits).
  - `scripts/build_native_prover.sh` is a source-pinned build recipe. See `docs/operations/pilot-native-proving.md`.
- **Pilot readiness checks.** `GET /pilot/readiness/{capability}/{target_id}` requires `usage:read` and reports whether the caller's own tenant target is ready: database reachability and migration history, an active-key round trip, and profile, trust, freshness and artifact availability. It is read-only; it never proves, repairs or decrypts retained data. See `docs/operations/pilot-readiness.md`.
- **Bounded pilot operations.**
  - Each Python process allows two pairing processes at once; saturation returns a retryable error.
  - Enrollment inventories are paginated and maintained atomically: `POST /pilot/credential/list` for bounded live discovery, and `POST /pilot/credential/backfill` to index retained enrollments page by page.
  - Root refresh scans up to 1,024 enrollments.
- **Canonical pilot signal schema.** `specs/pilot-signals-v3.json` is now the single source of truth for signal order, indices, tree depths and Poseidon tags. `scripts/generate_signal_constants.py` generates the Python, SDK (`generated-signals.ts`), Solidity (`generated/PilotSignalConstants.sol`) and Circom `main` declarations, plus `@clearproof/circuits`' `pilot-profile.json`. CI rejects drift with `--check`. The compiled R1CS is byte-identical to the previous hand-maintained sources.
- **`@clearproof/content`** exports `PROJECT_STATUS`, the shared release, profile, assurance and capacity facts. The docs site serves them at `/api/content/project`.
- **Onboarding and evaluation:**
  - a quick real-proof inspection with a tamper case (`node scripts/inspect_example.mjs`) next to the full local pilot with preflight (`docs/operations/onboarding.md`);
  - an evaluation guide, a voluntary synthetic-feedback form, a report template and an internal sample report (`docs/operations/evaluating-clearproof.md`).
- Developer Certificate of Origin enforcement: the required `dco` check (`scripts/check_dco.sh`) rejects pull-request commits without a `Signed-off-by` matching the author (bots exempt).

### Changed

- **`@clearproof/proof` (breaking):** `verifyProof` returns `isCompliant: false` and `sarReviewFlag: null` unless the proof is valid, and returns `valid: false` (instead of throwing) for wrong-length or malformed public signals. Packages declare `exports` maps; `proof` requires Node ≥20 and `cli` Node ≥22.12.
- `DOMAIN_CONTRACT_HASH` / `DOMAIN_CHAIN_ID` are parsed as full field elements (decimal or `0x` hex) instead of being truncated; bare hex without `0x` is rejected.
- CI: actions pinned by SHA, least-privilege permissions, concurrency, caching and job timeouts; `uv sync --locked`; duplicated test runs removed. The sanctions relay moved to `sanctions-relay.yml` and only relays a root merged to main.
- `make relay-sanctions` no longer rebuilds the tree (`make refresh-and-relay-sanctions` does both); `make benchmark` removed.
- **Development CI rebuilds the legacy parity vector from its input** and compares all 16 derived signals against the fixture before checking pairing (the "UNAPPROVED development circuits" job, gated by the required `circuits` check). Legacy E2E tests now need an explicitly supplied fresh artifact bundle; local `artifacts/` are ignored, and empty or incomplete bundles fail.
- `clearproof demo` is described as a synthetic legacy development proof. It creates its output directory with mode `0700`, and its manifest no longer claims a toolchain it didn't establish.
- The documentation site renders Markdown as CommonMark/GFM with raw HTML disabled, and adds canonical per-page metadata and a full technical sitemap.
- Dependencies:
  - `@clearproof/content` moves to `js-yaml` 5 (named `load` import; it ships its own types, so `@types/js-yaml` is gone).
  - `@clearproof/cli` moves to `commander` 15 and `chalk` 6.
  - The docs site moves to React 19.3 and Next 15.5.27. A root `postcss` 8.5.29 override replaces Next 15's vulnerable transitive pin, which clears the high-severity PostCSS audit finding without the Next 16 migration.
  - Development tooling moves to `vitest` / `@vitest/coverage-v8` 5, `turbo` 2.11, `dotenv` 18 and `@types/node` 26.
  - The unused Python drivers `asyncpg` and `aiosqlite` are removed.
  - Python dependencies get patch and minor updates: `fastapi` 0.142 (adds `opentelemetry-api` as a transitive dependency), `cryptography` 50.0.2, `grpcio` 1.84 and `ruff` 0.16.10. `abnf` stays pinned at 2.6.0 for SIWE 4.4.0 compatibility.
  - GitHub Actions move to current major versions, still pinned by SHA.

## [0.6.0] - 2026-09-26

All five packages are published at 0.6.0 through npm trusted publishing with signed provenance, including `@clearproof/circuits` for the first time since 0.3.0. Pre-production: nothing is independently audited, and keys remain development-only.

### Changed

- **`@clearproof/circuits` is now a source-only package (0.6.0).** It publishes the canonical `circuits/` sources for both the current `pilot-transfer-v3` profile and the legacy demo circuit. They are copied at publish time with `circomlib` includes rewritten to `circomlib/...` (compile with `-l node_modules`), plus a `MANIFEST.json` of repository and package SHA-256 hashes. `circomlib` (GPL-3.0) is a peer dependency. **Breaking:** no compiled WASM, proving keys or verification keys, and the API changes to `dir`, `pilot`, `legacy` and `includePath`. The previous package held a stale legacy-only copy of the sources and development artifacts.

### Fixed

- **`clearproof demo` no longer resolves the artifacts in `@clearproof/circuits` 0.3.0.** Those were compiled before the sanctions-leaf hashing fix and fail witness generation with the current demo input (`MerkleTreeVerifier` assertion), so `demo` from the published 0.5.0 CLI fails. The CLI no longer depends on `@clearproof/circuits`: generate matching development artifacts with `scripts/test_development_circuits.py` and pass `--artifacts <output>/legacy`. The existing error message explains this.

### Added

- **Issue reporting for people and AI agents.** `clearproof report` prints a pre-filled GitHub issue link with the CLI version, Node version and platform (`--json` for scripts and agents, `--doctor <file>` adds a whitelisted summary of a saved `clearproof doctor` result); nothing is sent. New docs page "Report an issue", a footer link, a README section, and an `AGENTS.md` section on what agents should include and never include. Issue forms gain a "Reported by" field.
- **Private vulnerability reporting** is enabled on GitHub and is now the preferred channel in `SECURITY.md`; email remains an alternative. GitHub Discussions is enabled, so the issue chooser's discussions link works.

## [0.5.0] - 2026-09-26

First npm release since 0.3.0. It publishes `@clearproof/proof`, `@clearproof/content`, `@clearproof/cli` and `@clearproof/contracts` at 0.5.0; `@clearproof/circuits` stays at 0.3.0. Version 0.4.0 was tagged on GitHub in July but never published to npm. All proving keys remain development-only, and nothing in this release has been independently audited.

### Release

- **npm packages now match the source pilot.** 0.5.0 includes the adoption pilot (merged in PR #27) and the `pilot-transfer-v3` proof profile, which 0.3.0 predates.
- **`@clearproof/content` is published** for the first time, so `@clearproof/cli` installs from npm. The CLI now depends on `@clearproof/proof` and `@clearproof/content` `^0.5.0` instead of `*`; the `circuits` dependency (legacy demo artifacts) resolves to the published 0.3.0.
- **Release workflow:** publishes through npm trusted publishing (OIDC) instead of a stored token, following npm's deprecation of 2FA-bypass publish tokens; provenance attestations are generated automatically. It uses Node 24 with npm 11.9.0 and a locked install, builds only the published packages, compiles the contracts, publishes content → proof → CLI → contracts, and skips versions already on npm so a partial release can be re-run. The PyPI job is disabled until a PyPI trusted publisher is configured (`PUBLISH_PYPI=true`).

### Changed

- **Proof profile `pilot-transfer-v3`: production tree depths** ([ADR 0011](docs/adr/0011-production-tree-depths.md)). The composed pilot circuit changes from `PilotCompliance(8, 8, 8)` to `PilotCompliance(32, 20, 20)`:
  - Capacity is now 2^32 credentials per issuance root, 2^20 authorized-issuer leaves and 2^20 − 2 sanctioned EVM addresses. Previously each tree held 256 leaves (254 addresses).
  - Public signals are unchanged. Keys change, so `pilot-transfer-v2` becomes a historical profile: current artifact/context checks reject it, and pinned read-only pairing can still inspect it.
  - Depths are defined once in `src/registry/pilot_tree.py`. Signed root snapshots must carry the exact depth for their kind. The registrar takes separate `issuance_depth`/`issuer_depth`, and `PilotTree` no longer caps entries at 256.
  - Circuit size grows from 51,728 to 95,408 constraints, so development setup uses `2^17` powers of tau. CI now uses the SHA-256-pinned PSE `ppot_0080_17.ptau` via `--prepared-ptau` instead of generating a single-party phase 1. Keys remain development-only.
  - **Regenerate development artifacts after upgrading.**

### Documentation

- Add a public adoption roadmap and publication boundaries; retain evaluation and usage semantics in operational docs while removing internal commercial preparation from the current public tree.

### Added

- **Native Python Poseidon** (`src/registry/poseidon.py`): pure-Python Poseidon over BN254 implementing the standard reference permutation. Round constants and MDS matrices (`src/registry/poseidon_constants.json`) are generated **clean-room** by `scripts/generate_poseidon_constants.py` (Apache-2.0) from the public Grain-LFSR parameter algorithm in the Poseidon paper (eprint 2019/458) — nothing is vendored from circomlibjs, preserving the repo's no-GPL posture (ADR 0001). Replaces the Node.js subprocess bridge (`scripts/poseidon_hash.js`) in `sanctions_list.py`, `issuer_registry.py`, `credential_registry.py`, and `scripts/build_sanctions_tree.py` — the API and tree builder no longer require a Node.js runtime at deploy time. Parity with circomlibjs (and therefore the in-circuit `Poseidon(n)` template) is enforced by `tests/unit/test_poseidon.py` (hardcoded vectors, optional live parity check, and a constants-regeneration consistency test).
- **Circuit static analysis in CI**: new `circuit-lint` job runs Circomspect (Trail of Bits) over all circuits via `scripts/circuit_lint.sh`. Five known-intentional findings (contract-constrained domain signals, constant compliance outputs, cosmetic `valid` signals) are allowlisted with inline justification; any new finding fails the build.
- **HPKE v2 envelopes** (`src/sar/hpke_envelope.py`): RFC 9180 hybrid public-key encryption for counterparty PII payloads — DHKEM(X25519, HKDF-SHA256)/HKDF-SHA256/AES-256-GCM, base mode. First increment of the SOTA plan's critical item #1: per-recipient key isolation replaces the shared-master-key model (one VASP's key compromise no longer exposes every envelope). Envelope format is versioned (`v=2`) with explicit suite identifiers so PQ-hybrid suites (draft-ietf-hpke-pq, e.g. X-Wing) can land as v3 without a format break. Key fingerprinting (`kid`) supports rotation and decrypt-audit trails. API-route migration to v2 and beneficiary public-key discovery via the registry are follow-ups. New dependency: `pyhpke` (MIT).
- **HPKE v2 wired into the proof gateway**: `POST /proof/generate` accepts `beneficiary_hpke_public_key` (base64url X25519 key) or the `BENEFICIARY_HPKE_PUBLIC_KEY` env var; when present, PII is sealed as an HPKE v2 envelope (returned in `pii_envelope`, algorithm field `HPKE-X25519-HKDF-SHA256-AES-256-GCM`). Without a key, the route falls back to v1 shared-key AES-256-GCM with a deprecation warning in the logs. `HybridPayload` gains an optional `pii_envelope` field, surfaced in the TRP/TRISA serializations. Integration test proves the v1 path is bypassed and the envelope round-trips to the beneficiary's private key.
- **HPKE key discovery** (spec 0.3.0): `GET /.well-known/clearproof.json` (`src/api/routes/discovery.py`) publishes this VASP's HPKE public key (`VASP_HPKE_PRIVATE_KEY`/`VASP_HPKE_PUBLIC_KEY` env); `src/protocol/discovery.py` resolves counterparty keys from their well-known documents with a 1-hour cache. `/proof/generate` key precedence: request field → `BENEFICIARY_HPKE_PUBLIC_KEY` env → well-known discovery from `destination_vasp_did` (fail-open to v1 with warning during migration; `HPKE_DISCOVERY_ENABLED=0` disables). `scripts/hpke_keygen.py` generates operator keypairs. `specs/well-known-clearproof.md` bumped to 0.3.0 with `hpkePublicKey`/`hpkeKeyId`/`hpkeSuites` fields and a rotation policy.
- **BLS12-381 gas benchmark** (ADR 0002 Open Task 1, done): `scripts/generate_verifier_bls.mjs` renders an EIP-2537 Groth16 verifier (`packages/contracts/contracts/bench/Groth16VerifierBLS.sol`); measured on Prague EVM with real proofs — **BLS12-381 363,588 gas vs BN128 341,504 (+6.5%)**. Benchmark test `test/Groth16VerifierBLS.bench.ts` (valid proof verifies, tampered rejected, BN128 baseline). Dev artifacts in `tests/vectors/compliance-bls/` (single-party setup; regenerate inputs with `scripts/make_bls_input.py`). Finding: circomlib Poseidon constants are curve-bound — production BLS migration must regenerate curve-correct Poseidon parameters. Hardhat local network now targets the Prague hardfork.
- **BLS verifier Sepolia deploy script**: `packages/contracts/scripts/deploy-verifier-bls.ts` — deploys `Groth16VerifierBLS`, verifies the committed BLS12-381 vector on-chain (valid accepted, tampered rejected), reports gas, and records the deployment. Validated end-to-end on a local Prague EVM (363,588 verify gas, matching the benchmark). Operator runs `npx hardhat run scripts/deploy-verifier-bls.ts --network sepolia` to complete the last ADR 0002 gate.
- **EIP-2537 chain matrix** (ADR 0002 Open Task 2, done): `scripts/check_eip2537.mjs` probes the PAIRING precompile on all ten target networks — **every chain (ethereum, sepolia, base, arbitrum, optimism, polygon + testnets) has BLS12-381 precompiles live**, resolving the "uneven L2 availability" caveat and enabling single-curve deployment. Exits non-zero on regression for release gating.
- `docs/adr/0002-bls12381-migration.md` — decision record for migrating Groth16 from BN254 to BLS12-381 (EIP-2537 live since Pectra, 2025-05-07), with measured gas data (+6.5%), the full chain matrix, and the curve-bound-Poseidon caveat. Only the operator-gated Sepolia confirmation deploy remains before DECIDED.
- `docs/internal/SOTA_PLAN_2026.md` — state-of-the-art alignment plan from the July 2026 ecosystem review.

### Fixed

- **Non-JSON-safe ciphertext in `/proof/generate` response**: `encrypted_pii` was returned as raw bytes, which 500s on real (non-UTF-8) ciphertext — previously masked by test mocks returning valid-UTF-8 fake ciphertext. Now base64-encoded.

### Removed

- **`MerkleNonMembership` template** (`circuits/lib/merkle_tree.circom`, `packages/circuits/src/lib/merkle_tree.circom`): dead code deprecated since v0.3.0 containing the pre-audit-fix vulnerabilities (free-input adjacency indices, unconstrained `LessThan` inputs). Superseded by `SanctionsNonMembership`; flagged by the new Circomspect gate. No compiled-circuit change (the template was never instantiated).

## [0.4.0] - 2026-07-20

### Added

- **Apache-2.0 Groth16 verifier (ADR 0001 Option B, resolved)**: `scripts/generate_verifier.mjs` renders `Groth16Verifier.sol` from any snarkjs verification key — an independent implementation on the MIT-licensed Pairing library (`packages/contracts/contracts/Pairing.sol`, Copyright 2017 Christian Reitwiessner, attribution in `NOTICE`). Replaces the GPL-3.0 snarkjs-generated verifier; **no GPL code remains in the repository**. Security checks implemented independently: ABI-level fixed-size public-signal array (count mismatches inexpressible) and canonical scalar-field range checks (revert on `>= r`). New Hardhat tests cover out-of-field revert and in-field tamper rejection.
- **Verifier parity (off-chain ≡ on-chain)**: committed test vector at `tests/vectors/compliance/` (input, proof, public signals, verification key, manifest). Verified off-chain via new `packages/proof/test/parity.test.ts` (snarkjs + tamper cases) and on-chain via `packages/contracts/test/Verifier.test.ts`, which now reads the committed vector instead of an ephemeral `/tmp` fixture — the on-chain proof test previously always skipped.
- `demo --export <dir>` CLI option writes the parity vector.
- `docs/internal/CEREMONY_RUNBOOK.md` — production MPC trusted-setup runbook: roles, contribution protocol, signed attestation template, finality beacon, abort conditions.
- `docs/adr/0001-groth16-verifier-licensing.md` — decision record for the GPL-3.0 snarkjs verifier (interim acceptance + pre-mainnet options).
- `specs/README.md` — specification lifecycle (draft/candidate/stable, SemVer, change process); spec front matter added to `well-known-clearproof.md`.
- CI: off-chain parity tests run in the TypeScript job; the circuits job now smoke-tests proof generation from a fresh build.
- `CHANGELOG.md` (this file) — Keep a Changelog format, SemVer policy.
- GitHub issue templates (bug report, feature request) and a pull request template.
- Developer Certificate of Origin (DCO) sign-off requirement documented in `CONTRIBUTING.md`.
- REUSE 3.3 licensing compliance: `REUSE.toml` bulk SPDX metadata, license texts in `LICENSES/`, and a `reuse lint` CI job.
- Protobuf supply-chain check: `scripts/regen_protobufs.sh` regenerates the gRPC stubs from `protos/` with a pinned `grpcio-tools` and documented post-processing; `make check-protobufs` and a CI job fail on drift. Generated stubs should no longer be hand-edited.
- "Assurance Status" section in `README.md` stating the current audit / trusted-setup posture.

### Fixed

- **Stale CLI demo input**: `DEMO_INPUT` predated the sanctions-leaf domain-hash fix (`28c9403`) and produced invalid witnesses (`MerkleTreeVerifier` assert failure) — the demo was broken against current circuits. Recomputed all Poseidon-derived values (domain-separated sanctions/issuer leaves, zero-subtree paths) against the current circuit.

### Changed

- ADR 0001 updated: Option D (upstream licensing clarification) completed without filing — iden3 affirmed the GPL-3 verifier template in snarkjs#138/#139 and declined relicensing in #199/#261; Option B amended with the recoverable MIT-licensed template ancestor (≤ snarkjs `577b3f3580`), then **resolved** via an independent Apache-2.0 implementation.
- `compile_circuits.sh` and CI now generate the Solidity verifier with `scripts/generate_verifier.mjs` instead of `snarkjs zkey export solidityverifier`.
- `compile_circuits.sh` now downloads the audited Hermez powers-of-tau (sha256-pinned, same as CI) instead of a local single-party ceremony by default; `CLEARPROOF_GENERATE_PTAU=1` restores local generation. Documents that snarkjs mixes OS randomness into contributions, so dev key sets are never byte-reproducible and `Groth16Verifier.sol` + `tests/vectors/` must be committed together.
- Release workflow: npm packages publish with `--provenance` (Sigstore attestations); added PyPI publish job using a trusted publisher (OIDC).

## [0.3.0] - 2026-05

### Added

- Durable storage layer (`src/storage/`): asyncpg/psycopg connection pools, migrations, hash-chained audit log (`StoredAuditEntry.compute_hash`).
- Multi-chain contract deployment and sanctions-root relay scripts (Hardhat).
- Production platform roadmap (`ROADMAP.md`) defining the production-readiness bar.
- Hierarchical `AGENTS.md` project knowledge base.

### Changed

- Storage tests skip cleanly when `DATABASE_URL` is unset.

[Unreleased]: https://github.com/repfigit/clearproof/compare/v0.7.2...HEAD
[0.7.2]: https://github.com/repfigit/clearproof/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/repfigit/clearproof/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/repfigit/clearproof/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/repfigit/clearproof/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/repfigit/clearproof/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/repfigit/clearproof/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/repfigit/clearproof/releases/tag/v0.3.0
