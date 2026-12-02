# PROJECT KNOWLEDGE BASE

**Generated:** 2026-05-21
**Commit:** 0f725e4
**Branch:** main

## OVERVIEW
ZK infrastructure for FATF Travel Rule compliance. Generates Groth16 proofs (Circom) attesting sanctions/credential/amount checks; hybrid payload bundles proof + AES-256-GCM encrypted PII for regulatory transmission without raw data exposure.

## STRUCTURE
```
clearproof/
├── src/                    # Python SDK (FastAPI, protocol, storage, chain, sar, registry)
├── packages/contracts/     # Solidity (Hardhat) — pilot: PilotGroth16Verifier, PilotCurrentRegistry, PilotRootCheckpoint; legacy: ComplianceRegistry, SanctionsOracle, …
├── packages/proof/         # TypeScript SDK (snarkjs) — generateProof/verifyProof
├── packages/cli/           # CLI (demo, proof generation)
├── packages/content/       # Marketing/content package
├── circuits/               # Circom sources (compliance.circom + test vectors)
├── tests/                  # pytest: unit/, integration/, compliance/
├── scripts/                # sanctions tree, circuit compile, deploy
├── apps/docs/              # Next.js documentation site
├── protos/                 # gRPC .proto for TRISA bridge
└── artifacts/              # Compiled circuit artifacts (wasm, zkey, vkey, ptau cache)
```

## WHERE TO LOOK
| Task | Location | Notes |
|------|----------|-------|
| Add compliance check | `src/protocol/compliance_proof.py` + `circuits/` | Keep Python model + circuit in sync |
| New protocol bridge | `src/protocol/bridges/` | Follow TRISA (gRPC), TRP (REST), TAIP-10 (VP) patterns |
| On-chain change | `packages/contracts/contracts/` | Hardhat test + multi-chain deploy |
| Sanctions update | `scripts/build_sanctions_tree.py` | Merkle root → oracle relay |
| Proof generation | `packages/proof/src/` or `src/prover/` | TS (snarkjs) vs Python paths |
| API route | `src/api/routes/` | JWT + SIWE auth required |
| Storage layer | `src/storage/` | psycopg 3 async pools, sanctions Merkle |
| Chain interaction | `src/chain/` | web3.py reader/writer + audit mirror |

## CODE MAP
| Symbol | Type | Location | Role |
|--------|------|----------|------|
| ComplianceProof | class | src/protocol/compliance_proof.py | Core proof builder (inputs → witness) |
| HybridPayload | class | src/protocol/hybrid_payload.py | ZK proof + encrypted PII envelope |
| Database | class | src/storage/database.py | Connection pool, migrations |
| SanctionsOracle | contract | packages/contracts/contracts/ | On-chain Merkle root storage |
| generateProof | fn | packages/proof/src/prover.ts | snarkjs fullProve wrapper |
| SIWEAuth | middleware | src/api/middleware/ | Sign-In with Ethereum + JWT |

## CONVENTIONS
- Python: ruff (E,F,I,W only), line-length 120, target 3.11+
- TypeScript: strict, vitest, noEmit for typecheck in CI
- Solidity: 0.8.24, optimizer runs=200
- Commits: conventional (feat/fix/docs/chore)
- Multi-chain: `make deploy NETWORK=<name>` then `make relay-sanctions`
- Circuit artifacts: committed only from audited trusted setup; dev builds are local-only
- PII_MASTER_KEY: required at API startup (64 hex chars or ≥32 UTF-8 bytes)
- HKDF_SALT: required stable deployment salt at API startup; only explicit `ALLOW_INSECURE_HKDF_SALT=1` enables the historical default for disposable tests/demos

## ANTI-PATTERNS (THIS PROJECT)
- NEVER log or store raw PII outside encrypted envelope
- ENS names are NEVER resolved for sanctions — raw hex addresses only
- Do not edit generated pb2/pb2_grpc files in `src/protocol/bridges/`
- Never skip sanctions oracle relay after root update — all chains must be consistent
- Production proving keys must come from documented multi-party ceremony
- Release versions must match until 1.0.0: workspace packages, the Python project, lockfiles, direct `@clearproof/*` ranges, and `PROJECT_STATUS.npmVersion` and `sourceVersion` are one version. Publish that version in the package. `tests/unit/test_release_versions.py` enforces it. Do not record a corrected `npmVersion` only after the tarball is immutable.

## COMMANDS
```bash
# Setup
npm install && uv sync --all-extras

# Build all workspaces
npm run build

# Compile circuits (requires circom + ptau)
bash scripts/compile_circuits.sh

# Test layers
npm run test:ts             # turbo (TypeScript + Hardhat workspace tests)
npm test                    # all Python (same scope as make test)
make test                   # all Python
make test-unit
make test-integration
make test-compliance

# Sanctions
make build-sanctions-tree
make update-sanctions-oracle NETWORK=ethereum
make relay-sanctions        # relay the committed root to all deployed chains (no rebuild)
make refresh-and-relay-sanctions  # rebuild the tree from live feeds, then relay

# Dev API
make dev                    # uvicorn src.api.main:app --reload

# Deploy
make deploy NETWORK=arbitrum-sepolia        # legacy 16-signal stack
make deploy-pilot NETWORK=sepolia           # pilot contracts; testnets/local only, no mainnet override
```

## REPORTING ISSUES (FOR AGENTS AND PEOPLE)

If you find a defect while using or working on clearproof and you are not fixing it in this change, report it:

1. **Security vulnerabilities:** never in a public issue. Hand them to your human to report privately at https://github.com/repfigit/clearproof/security/advisories/new (or security@clearproof.world). See `SECURITY.md`.
2. **Everything else:** check for an existing issue first (`gh issue list --repo repfigit/clearproof --search "<keywords>"`).
3. Get a pre-filled report: `clearproof report --json --title "<one line>"` (add `--doctor <file>` with a saved `clearproof doctor` result for artifact problems). It returns the issue URL with the CLI version, Node version and platform filled in, and nothing is sent.
4. Or file directly: `gh issue create --repo repfigit/clearproof --template bug_report.yml --title "[Bug]: <one line>"` (or `feature_request.yml`).
5. Include: what happened vs. expected, minimal reproduction commands, version or commit, proof profile, and the component. Set **Reported by** to the AI-agent option.
6. **Never include** personal data, private keys, mnemonics, API keys, `PII_MASTER_KEY`, decrypted envelopes, database URLs or real customer records. Use synthetic data in reproductions.
7. Prefer having a person review before submitting. Do not file duplicates, and do not open issues as a side effect of unrelated tasks unless asked.

## NOTES
- API refuses to start without valid PII_MASTER_KEY and configured HKDF_SALT (unless the explicit local-demo salt opt-in is set)
- Circuit compilation (~5 min first run). `scripts/compile_circuits.sh` (legacy circuit only) downloads the Hermez ptau18; CI instead caches the pinned PSE `ppot_0080_17.ptau` and runs `scripts/test_development_circuits.py` for both profiles
- TRISA bridge depends on generated protobufs — regenerate via protoc if protos/ changes
- Multi-chain deployment uses Hardhat scripts in `packages/contracts/scripts/`

## LAYOUT NOTES
- Python package installs as `clearproof` (pyproject.toml) but source lives at `src/` with internal imports `from src.api...`, `from src.protocol...`.
- This is deliberate (monorepo + editable install) but unusual. New contributors often trip on the `src.` prefix.
- All AGENTS.md files document the actual import paths used in this repo.

<!-- BEGIN:turborepo-agent-rules -->

# This is NOT the Turborepo you know

Turborepo configuration, task behavior, and CLI commands can vary between installed versions and may differ from your training data. Resolve the `turbo` package from this file's directory or relevant workspace; in monorepos, it may not be visible from the repository root. For example, run `node -p "require.resolve('turbo/package.json')"` from a workspace that depends on `turbo`.

Read `docs/README.md` inside that installed package first, then read the relevant pages from its `docs/` directory before changing Turborepo configuration or commands. Heed deprecation notices. These bundled docs match the installed package version and are available without network access.

This block is written and re-added by `turbo` before repository-scoped commands when an AI agent is detected. In the Turborepo source repository, its template is defined in `crates/turborepo-cli/src/cli/agent_guidance.rs`. Removing the managed block while updates are enabled means a later qualifying invocation will add it again. Set `"agentGuidance": false` in the root `turbo.json` or `turbo.jsonc` to opt out; this does not remove an existing block. Keep the block committed with your work to avoid an uncommitted change on the next agent invocation.
<!-- END:turborepo-agent-rules -->
