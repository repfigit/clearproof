# @clearproof/contracts

Solidity sources and compiled ABIs for the Clearproof contracts. Nothing here is audited. No approved verification key exists: `PilotGroth16Verifier` takes its key at construction. The pilot contracts are not deployed on any network.

The legacy 16-signal `compliance.circom` profile has been retired. Its contracts (`Groth16Verifier`, `VerifierRouter`, `ComplianceRegistry`, `VASPRegistry`, `SanctionsOracle`, `SanctionsRootRelay`, `ISanctionsRootReceiver`, `MockVerifier` and the `bench/Groth16VerifierBLS` benchmark) and their deployment, relay and benchmark scripts were removed. Releases up to 0.10.0 still contain them; do not treat a proof, root or record accepted by one of them as a pilot authorization.

## Install

```bash
npm install @clearproof/contracts
```

Sources are under `contracts/` and Hardhat artifacts (ABI and bytecode) under `artifacts/contracts/<Name>.sol/<Name>.json`. Test-only contracts (`MockPilotVerifier`, `PairingHarness`) are in the repository and are not published in releases after 0.7.2.

## Pilot contracts (`pilot-transfer-v3`, current profile)

Not deployed on any public network; there is no committed deployment record for them. In a source checkout, `scripts/deploy-pilot.ts` (`make deploy-pilot NETWORK=<testnet>`) deploys `PilotGroth16Verifier`, `PilotCurrentRegistry` and `PilotRootCheckpoint` strictly to local Hardhat or `testnet: true` networks with no mainnet override, and the repository's tests and local acceptance run exercise them on a local development EVM.

| Contract | Role |
|----------|------|
| `PilotGroth16Verifier` | Groth16/BN254 pairing check over the eight `pilot-transfer-v3` public signals. The verification key and artifact-manifest digest are fixed at construction. It reports `assurance = development-unapproved`. It does not reconstruct statements or consume nullifiers. |
| `PilotCurrentRegistry` | Per-tenant checkpoint heads, publisher-attested statement bindings, a read-only `inspect` and a `mirror` of authorization receipts. Checks `domain_chain_id` against `block.chainid` and `domain_registry` against its own address; the circuit does not constrain either. |
| `PilotRootCheckpoint` | Publisher-attested root-approval checkpoints (snapshot digest, root, revision, validity window). |
| `Pairing` | alt_bn128 pairing library used by `PilotGroth16Verifier` (MIT). |

Limits of the pilot contracts:

- PostgreSQL in the operator's gateway owns authorization consumption and replay protection. `PilotCurrentRegistry` only mirrors receipts that were already consumed. It cannot create an authorization.
- The registry trusts each tenant's publisher. It cannot detect a publisher that attests a false statement binding, and a passing pairing check alone is not an authorization.
- Both registries use OpenZeppelin `AccessControlDefaultAdminRules` and can be paused. Heads published under an earlier publisher epoch are not current.

See the [statement specification](https://github.com/repfigit/clearproof/blob/main/specs/pilot-transfer-v3.md), the [registry notes](https://github.com/repfigit/clearproof/blob/main/docs/internal/PILOT_CURRENT_REGISTRY.md) and the [root checkpoint guide](https://github.com/repfigit/clearproof/blob/main/docs/operations/pilot-root-checkpoint.md).

## Retired legacy deployment record

`deployments/sepolia.json` is kept as a historical record of the retired legacy 16-signal deployment (July 20, 2026: `Groth16Verifier`, `VASPRegistry`, `SanctionsOracle`, `ComplianceRegistry`, `SanctionsRootRelay`). The sources and scripts for those contracts are no longer in this package, nothing in the repository reads or relays to them, and they are not a pilot deployment. The `*-l2-verify-cost.json` and `sepolia-bls-bench.json` files are historical benchmark measurements of the retired verifiers (ADR 0002, AIF-99), kept as records only.

## Development

```bash
cd packages/contracts
npx hardhat compile
npx hardhat test
```

## Links

- [Main repository](https://github.com/repfigit/clearproof)

## License

Apache-2.0
