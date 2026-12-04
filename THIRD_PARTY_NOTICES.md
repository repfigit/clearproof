# Third-Party Notices & License Attributions

Clearproof source code, circuits, smart contracts, SDKs, CLI, and documentation are licensed under the **Apache License, Version 2.0** (`LICENSE`), except where explicitly noted in `NOTICE`, `REUSE.toml`, and `LICENSES/`.

> **Not Legal Advice:** This notice documents third-party components, copyleft dependencies, and visual/font provenance present in this repository as of **2026-12-03** (`v0.10.0`). Consult qualified legal counsel regarding licensing obligations for downstream commercial distribution.

---

## 1. Vendored / Ported Source Components in This Repository

| Path | Upstream Component | License | Attribution |
| --- | --- | --- | --- |
| `packages/contracts/contracts/Pairing.sol` | `alt_bn128` pairing library | MIT | Copyright 2017 Christian Reitwiessner; ported to Solidity `^0.8.24` by clearproof contributors (`LICENSES/MIT.txt`). |
| `scripts/l2_cost_model.py` | `FlzCompressLen` port from `ethereum-optimism/op-geth` (`core/types/rollup_cost.go`, commit `647c346e2bef...`) | LGPL-3.0-or-later | Copyright 2022 The go-ethereum Authors (`LICENSES/LGPL-3.0-or-later.txt`). Standalone development analysis tool; not part of the proof SDK or deployed verifier. |

---

## 2. Copyleft Runtime & Build Dependencies (Explicit Disclosure)

### GPL-3.0 (Iden3 Circom / snarkjs Ecosystem)
The following npm dependencies used for Circom circuit compilation, JS witness calculation, and optional BN254 Groth16 proving/verification are licensed under **GPL-3.0**:

- `snarkjs`, `circomlib`, `circomlibjs`, `circom_runtime`, `ffjavascript`, `r1csfile`, `fastfile`, `wasmbuilder`, `wasmcurves`, `@iden3/bigarray`, `@iden3/binfileutils`

**Boundary & Downstream Implications:**
- **Python API / Native Prover:** The Python API runs Node `snarkjs` / `rapidsnark` in isolated subprocesses (`PilotPairingVerifier`, `PilotProver`, `PilotNativeProver`) rather than linking GPL-3.0 code into the Python process.
- **TypeScript SDK (`@clearproof/proof`) & Docs Playground (`apps/docs`):** `@clearproof/proof` declares `snarkjs` as a runtime dependency, and `apps/docs` bundles `snarkjs` into the client-side `/playground` Tab 1 BN254 verifier. Because **GPL-3.0 is strong copyleft**, distributing a combined browser bundle or proprietary application incorporating `snarkjs` carries GPL-3.0 source-disclosure obligations. Review with IP counsel (or replace client-side pairing with a permissive verifier) before any closed-source or commercial SaaS distribution.

### LGPL-3.0-only (Python PostgreSQL Driver)
The following Python packages are licensed under **LGPL-3.0-only**:

- `psycopg`, `psycopg-binary`, `psycopg-pool`

Used as unmodified, dynamically imported Python libraries via standard `pyproject.toml` / `uv` installation so users can freely substitute or relink compatible versions.

### Optional Native Binaries & Dev-Only Tooling (LGPL-3.0)
- Platform-optional `@img/sharp-*` / `libvips` bindings pulled transitively by Next.js image tooling (LGPL-3.0-or-later, unmodified optional native binaries).
- `web3-utils` (LGPL-3.0, dev-only transitive dependency of `solidity-coverage` under `packages/contracts`; never shipped in runtime artifacts).

---

## 3. Permissive Dependencies with Missing Package Metadata

- `khroma@2.1.0` (transitive dev/docs dependency via `apps/docs` → `nextra` → `@theguild/remark-mermaid` → `mermaid`): Published without a `"license"` field in its `package.json`, causing automated scanners to report `UNKNOWN`. Upstream repository (`github:fabiospampinato/khroma`) is licensed under the **MIT License**.

---

## 4. Fonts, Visual Assets & Analytics

- **Fonts:** `apps/docs` uses the Nextra system font stack with **zero** runtime calls to Google Fonts or external font CDNs.
- **Visual Assets:** `apps/docs/public/logo.png` is original project artwork. No third-party trademark SVGs (`next.svg`, `vercel.svg`) or restricted government seals are shipped.
- **Analytics:** `apps/docs` loads `@vercel/analytics` (MPL-2.0) **only** when `process.env.VERCEL === '1'` (cookieless aggregated pageviews).

---

## 5. Third-Party Trademarks & Non-Affiliation

Fireblocks, BitGo, Anchorage Digital, Coinbase Prime, HashiCorp Vault, OpenVASP TRP, TRISA, Ethereum, and Vercel are trademarks of their respective owners. All mentions in code and documentation are strictly descriptive of technical interoperability and imply no affiliation, sponsorship, or endorsement.
