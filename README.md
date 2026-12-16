# clearproof

Privacy-focused evidence for crypto transfers. Clearproof combines scoped
zero-knowledge statements, encrypted transfer information, policy decisions and
retained evidence for controlled evaluation by stablecoin processors and custodians.
A valid proof establishes its encoded statement; it does not establish legal
compliance, source truth, counterparty acceptance or settlement by itself.

**Public developer preview** · December 16, 2026. Use synthetic data only.
npm packages and this source checkout are at **0.12.1** and include the local pilot and the current `pilot-transfer-v3` profile. Current circuits and
contracts have not completed independent audits, and generated proving keys are
explicitly unapproved development artifacts.

## Local adoption pilot

The public source on `main` implements:

- Authenticated credential enrollment, holder-bound issuance membership and a
  canonical transfer/context projection with exact asset and valuation arithmetic.
- Encrypted tenant-scoped storage, retained policy/root/revocation history,
  actor-bound retries and atomic authorization consumption.
- Explained policy evaluation, comparison, review and activation history.
- Signed synthetic custody-event ingestion, simulated bilateral outcomes and
  read-only transfer investigations with independent lifecycle states.
- Non-authorizing observation reports with scoped coverage, disagreement and timing.
- Recipient-encrypted historical exports and offline review under independently
  configured proof, policy, source, decision, status and timing authorities.

The [acceptance audit](docs/plans/adoption-pilot-acceptance-audit.md) maps each
requirement to source and tests. The [implementation plan](docs/plans/2026-09-05-adoption-pilot-implementation.md)
tracks M0–M5 and the separate customer, integration, distribution and production
gates. Local simulation is not evidence of customer adoption or live interoperability.

## Start from a source checkout

Start with [the two onboarding paths](docs/operations/onboarding.md): a Node-only
synthetic sandbox with a tamper case, or the complete current pilot with
preflight and recovery.

For a [synthetic evaluation and benchmark](docs/evaluation/offline-evaluation.md),
run the following from a built source checkout with a new output directory.

```bash
node packages/cli/dist/index.js evaluate --cases 100 --out "$(mktemp -d)/evaluation"
```

Open the printed HTML path for timings and verification results. This offline
exercise creates no Groth16 proof. Operators can also
[resume sanctions re-screening](docs/operations/sanctions-rescreening.md)
and [prepare an independent review packet](docs/audit/AUDIT_READINESS_DOSSIER.md).

With Docker, one command builds development keys and runs the complete pilot
acceptance without installing the prerequisites on the host; see the
[container guide](docs/operations/pilot-container.md):

```bash
docker compose -f compose.pilot.yaml up --build
```

Without Docker, install the host prerequisites documented in the
[local acceptance guide](docs/operations/local-pilot-acceptance.md), then:

```bash
npm exec --yes --package=npm@11.9.0 -- npm ci
uv sync --frozen --extra dev --python 3.12
npm run build

# Download and verify the pinned powers-of-tau file using the linked guide.
# Both output directories must be new. These keys are development-only.
.venv/bin/python scripts/test_development_circuits.py /absolute/new-development-artifacts \
  --prepared-ptau /absolute/ppot_0080_17.ptau
.venv/bin/python scripts/test_pilot_local.py \
  /absolute/new-development-artifacts/pilot /absolute/new-pilot-run \
  --postgres-bin /usr/lib/postgresql/18/bin --preflight
.venv/bin/python scripts/test_pilot_local.py \
  /absolute/new-development-artifacts/pilot \
  /absolute/new-pilot-run \
  --postgres-bin /usr/lib/postgresql/18/bin
```

The runner owns a disposable PostgreSQL cluster and loopback EVM, exercises real
proofs and retains synthetic reports plus an encrypted historical export. The
same guide provides exact offline-reproduction commands and private-output rules.
The [compatibility matrix](docs/operations/pilot-compatibility.md) and
[operator runbook](docs/operations/pilot-observability.md) describe version,
migration, recovery and observability limits.

Use the [OpenAPI specification](specs/openapi-pilot-v1.json) to inspect request
models, upload limits and signed webhook headers offline. The
[API walkthrough](docs/operations/onboarding.md#explore-the-api-and-current-sdk)
shows how to check the specification and distinguish inspection from authorization.

The API requires valid independently configured storage keys and tenant/trust
configuration. Start with [.env.example](.env.example) and the
[tenant storage guide](docs/operations/pilot-tenant-storage.md). A successful
`/health` response is process liveness, not pilot readiness. Do not put keys,
customer information or decrypted envelopes in logs or source control.

Current-profile [proving jobs](docs/operations/pilot-proving-jobs.md) use an
encrypted PostgreSQL queue and a separate Linux worker. The API admits work with
`POST /pilot/proof/jobs`; it rechecks current state before returning completed
proofs. Queue completion does not authorize a transfer.
The worker can select an [optional pinned native backend](docs/operations/pilot-native-proving.md),
with JavaScript fallback and independent pairing of native results.

## Proof and authorization boundaries

The current `pilot-transfer-v3` profile has **eight public signals**, with no
public amount tier or SAR advisory flag. The credential-bound projection and
approved roots are reconstructed from trusted inputs. See the
[v3 statement](specs/pilot-transfer-v3.md) and
[signal reference](docs/internal/CIRCUIT_SIGNALS.md).

Python and Solidity check matching real proof statements. API/SDK clients use
server-selected trust, PostgreSQL owns authorization consumption, and contracts
mirror already-consumed receipts under source-validated publisher checkpoints.
Read-only inspection and observation cannot consume an authorization. See the
[current registry boundary](docs/internal/PILOT_CURRENT_REGISTRY.md).

The older `compliance.circom` **16-signal** legacy profile has been **retired and
removed** from source, together with its contracts (`ComplianceRegistry`, legacy
`Groth16Verifier`, `SanctionsOracle` and relay), the `/proof/*`, `/credential/*`
and `/metrics` API routes, and its SDK and CLI paths. It was unsound against an
untrusted prover: `wallet_address_hash` and `actual_amount` were free private
inputs, so the sanctions check and the amount tier / SAR flag were prover-chosen,
and its credential circuit had no issuance-tree check, so anyone could mint a
credential. Never accept a legacy proof as evidence. All current artifact
manifests retain development assurance; production configuration rejects
unapproved keys.

## Post-quantum experiments

From a built checkout, run `node packages/cli/dist/index.js crypto assess` to see the pilot's cryptographic dependencies. The [synthetic benchmark](docs/internal/PQ_EXPOSURE.md) exercises ML-KEM-768 with X25519 and requires both Ed25519 and ML-DSA-65 signatures. The [draft packet](specs/experimental-hybrid-v1.md) stays outside the live API. The pilot still uses HPKE v2 and Groth16.

## Packages and deployments

| Public npm package | Checked version | Availability |
| --- | --- | --- |
| [@clearproof/proof](https://www.npmjs.com/package/@clearproof/proof) | 0.12.1 | Pure-TS `pilot-transfer-v3` & offline evidence verifiers, pilot API clients (legacy 16-signal SDK removed in 0.11.0); signed provenance. Proving still requires matching artifacts |
| [@clearproof/cli](https://www.npmjs.com/package/@clearproof/cli) | 0.12.1 | `npm install @clearproof/cli`; includes `evaluate`, `sandbox`, `verify-pack` and `report`; signed provenance |
| [@clearproof/content](https://www.npmjs.com/package/@clearproof/content) | 0.12.1 | Documentation used by the CLI |
| [@clearproof/contracts](https://www.npmjs.com/package/@clearproof/contracts) | 0.12.1 | Solidity sources and ABIs, including the pilot contracts; signed provenance. Not a deployment |
| [@clearproof/circuits](https://www.npmjs.com/package/@clearproof/circuits) | 0.12.1 | Circom sources for `pilot-transfer-v3` (legacy 16-signal circuit removed in 0.11.0); source only, no artifacts or keys; signed provenance |

Recorded Sepolia addresses are in the [deployment manifest](packages/contracts/deployments/sepolia.json)
and [public contract documentation](apps/docs/app/docs/contracts/page.mdx).
They are historical test deployments of the retired legacy contracts, not evidence that the current profile is
deployed or independently reviewed. Local acceptance makes no shared-network
transaction or production fund movement.

## Development and next steps

`make test` runs Python tests. `npm run test:ts` runs uncached workspace tests;
provide the pilot development artifact directory and the selected Python executable
as documented to include all contract cases. `npm run build` builds the workspaces.
CI commands are maintained in [.github/workflows/ci.yml](.github/workflows/ci.yml);
local results do not assert remote CI success.

Source lives in `src/` and uses `src.*` imports despite the Python distribution
name `clearproof`. Circom sources are in `circuits/`; TypeScript SDK, CLI,
contracts and shared content are under `packages/`; the documentation app is
`apps/docs/`. The [proof-system decision](docs/adr/0003-proof-system.md) records
the implemented Groth16 choice and its assurance limits.

The [adoption roadmap](docs/ADOPTION_ROADMAP.md) describes public priorities and
ways to contribute. Use the [evaluation guide](docs/operations/evaluating-clearproof.md)
and [usage inventory](docs/operations/usage-inventory.md) to interpret examples
and counters. Live customer/provider access, broader issuer/wallet support,
ongoing re-screening and independently reviewed production operations remain
follow-on gates. See [SECURITY.md](SECURITY.md) for reporting.

## Reporting issues

- **Bugs and feature requests:** [open an issue](https://github.com/repfigit/clearproof/issues/new/choose). `clearproof report` prints a link with your CLI version, Node version and platform already filled in; `clearproof report --json` gives the same for scripts and AI agents. Nothing is sent until you submit.
- **Security vulnerabilities:** [report privately](https://github.com/repfigit/clearproof/security/advisories/new) or email security@clearproof.world; never in a public issue. See [SECURITY.md](SECURITY.md).
- **Questions and design discussion:** [GitHub Discussions](https://github.com/repfigit/clearproof/discussions).

AI agents are welcome to file reports; [AGENTS.md](AGENTS.md#reporting-issues-for-agents-and-people) describes what to include and what never to include.

## License

[Apache-2.0](LICENSE) for clearproof code except the attributed components below, per [REUSE.toml](REUSE.toml) (SPDX metadata, verified in CI).

One third-party component: [`packages/contracts/contracts/Pairing.sol`](packages/contracts/contracts/Pairing.sol) is the MIT-licensed alt_bn128 pairing library (Copyright 2017 Christian Reitwiessner), ported to Solidity 0.8 — attribution in [NOTICE](NOTICE). The on-chain Groth16 verifier is clearproof's own Apache-2.0 implementation generated by `scripts/generate_verifier.mjs` — it does **not** use the GPL-3.0 snarkjs template (see [ADR 0001](docs/adr/0001-groth16-verifier-licensing.md)). License texts live in [`LICENSES/`](LICENSES/).

The standalone [historical L2 cost model](scripts/l2_cost_model.py) includes an
op-geth FastLZ port under LGPL-3.0-or-later, with attribution in [NOTICE](NOTICE).
It is a development analysis tool, not part of the proof SDK or deployed verifier.
