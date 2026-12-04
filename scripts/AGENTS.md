# SCRIPTS/ AGENTS.md

**Scope:** Operational / build scripts (not application code).

## OVERVIEW
Build, acceptance and operational scripts for reproducible proofs and sanctions data:

- `build_sanctions_tree.py` — fetches OFAC + EU lists, normalizes crypto addresses and writes `artifacts/sanctions_tree.json`. Its `sorted_addresses` list is the input to the pilot tree. It is a plain address list (`clearproof-sanctions-address-list-v1`); the legacy Poseidon tree, `--depth` and the `SanctionsOracle` relay were removed.
- `build_pilot_sanctions_tree.py` — derives the pilot-transfer-v3 raw-address tree (`PilotSanctionsTree`, depth 20, key-sorted) from `artifacts/sanctions_tree.json` (or `--fetch`, reusing the `build_sanctions_tree.py` fetchers/normalizer) and writes `artifacts/pilot_sanctions_tree.json`; `--verify` rebuilds it from the published address list.
- `sanctions_tree_diff.py` — used by `sanctions-update.yml`: compares the freshly built feed address-list digest (`sanctions_tree.json`) and pilot tree root with the copies committed at a git ref (`artifacts/` is ignored, so `git diff` cannot), enforces the 50% address-count floor and writes the workflow outputs (`changed`, `feed_changed`, `pilot_changed`, counts).
- `publish_pilot_sanctions_head.py` — human-confirmed publication of a signed `sanctions-root` approval for that tree as a `PilotCurrentRegistry` `Kind.Sanctions` head (default) or `PilotRootCheckpoint` approval. Dry-run with `--dry-run`.
- `test_development_circuits.py` — compiles `pilot_compliance.circom`, runs an UNAPPROVED development phase 2 (with `--prepared-ptau`, CI uses the pinned PSE `ppot_0080_17.ptau`, 2^17), proves the synthetic witness and runs the real-proof Python and Hardhat acceptance suites. Dev zkeys are never byte-reproducible. (`compile_circuits.sh`, the legacy-only pipeline, was removed with the legacy profile.)
- `poseidon_hash.js` — Node.js comparison helper; Python tree builders use native `src/registry/poseidon.py`.
- `regen_protobufs.sh` — regenerates gRPC stubs from `protos/` with pinned grpcio-tools + documented post-processing; `--check` mode runs in CI.
- `generate_verifier.mjs` — renders an Apache-2.0 Groth16 Solidity verifier from a snarkjs verification key (replaces the GPL-3.0 snarkjs exporter; see docs/adr/0001). Never reintroduce `snarkjs zkey export solidityverifier`.

## KEY RULES (ALSO IN ROOT)

- **ENS names are NEVER resolved** — only raw hex addresses enter the sanctions tree (`normalize_address` enforces this).
- **Build script version** (`BUILD_SCRIPT_VERSION`) must be bumped on any normalization or tree logic change.
- **After running `build_sanctions_tree.py`** rebuild the pilot tree with `build_pilot_sanctions_tree.py` and publish its signed root with `publish_pilot_sanctions_head.py` on every pilot deployment. Skipping this is a critical anti-pattern (see root AGENTS.md).
- Development regeneration: `uv run python scripts/test_development_circuits.py /tmp/new-development-output` builds fresh pilot artifacts and runs real local-EVM acceptance. Unapproved development keys, generated verifiers and compiled artifacts stay local; production replacements require the documented audited multi-party ceremony and a complete matching key set.

## WHERE TO LOOK

| Task | File | Notes |
|------|------|-------|
| Rebuild sanctions address list | `build_sanctions_tree.py` | `--verify` re-checks the list is canonical and its count/digest match |
| Rebuild / verify pilot sanctions tree | `build_pilot_sanctions_tree.py` | `--verify` re-derives the root from the published address list |
| Change address normalization | `normalize_address()` in build script | Update `BUILD_SCRIPT_VERSION` and test vectors |
| Compile circuits locally | `test_development_circuits.py` | Requires circom + node; output stays unapproved |
| Compare Poseidon implementations | `poseidon_hash.js` | Parity helper; application hashing is native Python |

## ANTI-PATTERNS

- NEVER skip pilot sanctions head publication after a tree rebuild.
- NEVER resolve ENS names or use any name service when building the sanctions list.
- NEVER commit real `artifacts/sanctions_tree.json` containing live PII-derived data (the tree itself is public, but the build process must remain reproducible from public sources).

## COMMANDS (from root)

```bash
# Rebuild tree (fetches live lists)
python scripts/build_sanctions_tree.py

# Verify existing tree is reproducible
python scripts/build_sanctions_tree.py --verify

# Derive and re-verify the pilot sanctions tree
uv run python scripts/build_pilot_sanctions_tree.py
uv run python scripts/build_pilot_sanctions_tree.py --verify

# Compile circuits + prove with UNAPPROVED dev keys (new output dir)
uv run python scripts/test_development_circuits.py /absolute/new-dir --prepared-ptau <ptau>
```

## NOTES

These scripts are intentionally kept outside the main packages so they can be run in minimal CI containers. All critical operational guidance (especially the "pilot tree → sanctions head publication" requirement) lives in the root AGENTS.md under ANTI-PATTERNS and COMMANDS. This file exists only to orient someone who has landed in the `scripts/` directory.
