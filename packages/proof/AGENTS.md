# PACKAGES/PROOF AGENTS.md

**Scope:** TypeScript SDK (`@clearproof/proof`) — API clients and offline verifiers for the current `pilot-transfer-v3` profile, and discovery/encoding helpers.

## OVERVIEW
Thin clients of the operator API for `pilot-transfer-v3`, pure-TypeScript offline verifiers (`pilot-verifier.ts`), and a lightweight VASP discovery helper via `.well-known/clearproof.json`.

The legacy 16-signal profile (`generateProof`, `verifyProof`, threshold helpers) was **retired and removed**: its circuit was unsound against an untrusted prover (wallet hash and amount were free private inputs; the credential circuit had no issuance-tree check). Do not reintroduce it.

## STRUCTURE
```
packages/proof/
├── src/
│   ├── index.ts               # Public exports (the only supported entry point; see package.json "exports")
│   │
│   ├── snarkjs.d.ts           # Type declarations for snarkjs (used by pilot-verifier.ts)
│   │
│   │   # Shared helpers
│   ├── field.ts               # BN254 scalar modulus + canonical decimal field-element validators
│   ├── canonical.ts           # Restricted canonical JSON bytes + domain-separated record digests
│   │
│   │   # Current pilot profile (pilot-transfer-v3) — thin clients of the operator API
│   ├── api-client.ts          # requestReport/reportEndpoint: bounded, authenticated POST to the gateway
│   ├── generated-signals.ts   # Generated pilot signal constants (from specs/pilot-signals-v3.json)
│   ├── pilot-verifier.ts      # Offline pilot-transfer-v3 Groth16, supervisor pack, TRP-v3 and root-quorum verifiers
│   ├── pilot-clients.ts       # Typed control-plane wrappers over requestPilotApi
│   ├── authorization.ts       # authorizeCurrentProof + receipt validation; pilot signal indices [3]/[5]
│   ├── current-inspection.ts  # inspectCurrentProof (read-only; never consumes an authorization)
│   ├── observation.ts         # createObservation/readObservation + portable-record consistency
│   ├── observation-page.ts    # listObservations (paged retained-record discovery)
│   ├── observation-cohort.ts  # reportObservationCohort (selected-cohort consistency)
│   ├── wallet-ownership.ts    # walletOwnershipSigningMessage (v1 canonical text, v2 SIWE message)
│   ├── eip55.ts               # toChecksumAddress (internal; used by the SIWE renderer)
│   │
│   │   # VASP discovery (self-declared .well-known metadata)
│   ├── discovery.ts           # discoverVASP, supportsChain, DiscoveryClient, cache
│   ├── discovery-profile.ts   # Target parsing, document schema, HPKE key decoding
│   └── discovery-transport.ts # Node HTTPS transport with EgressPolicy (DNS resolved once, vetted IP)
├── test/                      # Vitest unit tests (100% coverage gate via test:coverage)
└── dist/                      # Compiled output (generated)
```

## WHERE TO LOOK
| Task | Location | Notes |
|------|----------|-------|
| Offline pilot proof verification | `pilot-verifier.ts` | Signal order comes from `generated-signals.ts` |
| Validate public signals | `field.ts` | Use `isFieldElementString`/`isFieldElementArray` before any `BigInt()` on caller input |
| Pilot signal indices | `authorization.ts` | `AUTHORIZATION_NULLIFIER_INDEX`/`PROOF_EXPIRES_AT_INDEX`; `test/signal-order.test.ts` checks them against `src/prover/pilot_compliance.py` |
| Add discovery metadata field | `discovery.ts` + types | Update well-known schema docs too |

## PUBLIC API

Everything is exported from the package root (`@clearproof/proof`); there are no supported subpath imports.

Field helpers: `SCALAR_FIELD_MODULUS`, `isFieldElementString`, `isFieldElementArray`. Constants: `PILOT_PUBLIC_SIGNAL_COUNT`, `AUTHORIZATION_NULLIFIER_INDEX`, `PROOF_EXPIRES_AT_INDEX`.

**Current pilot (pilot-transfer-v3) API clients** — the operator gateway is the trust boundary; these validate response shape and digests only:
```ts
import { authorizeCurrentProof, inspectCurrentProof, createObservation, readObservation,
  listObservations, reportObservationCohort, requestReport, reportEndpoint } from '@clearproof/proof';
```
`authorizeCurrentProof` is the only call that consumes an authorization. Inspection and observation are read-only.

**Offline pilot proof verification:** `verifyPilotProof(proof, signals, vkey, { now, expectedChainId, expectedRegistry, expectedVkeySha256? })` fails closed — the three required options yield `missing_*` reasons when absent, the vkey must be Groth16/bn128 with `nPublic: 8` and 9 `IC` points (`invalid_vkey_shape`), and `expectedVkeySha256` (`pilotVerificationKeySha256`, canonical-JSON SHA-256) pins the key (`vkey_mismatch`). Root-quorum verifiers never trust the unsigned attestation `signed_at`; authority validity uses the signed snapshot `issued_at`.

**Canonical encoding / wallet ownership:** `canonicalBytes`, `recordDigest`, `walletOwnershipSigningMessage` (validates context, including `expected.siweDomain`/`siweResource` for v2 and a control-character ban on SIWE fields, then returns the v1 text or the v2 SIWE message), `siweWalletOwnershipMessage` (v2 renderer, no validation). Types: `WalletOwnershipChallenge`, `WalletOwnershipChallengeV2`, `AnyWalletOwnershipChallenge`. `toChecksumAddress` (`eip55.ts`) and `isoEpoch` stay internal.

**VASP discovery (optional convenience):**
```ts
import { discoverVASP, supportsChain, clearDiscoveryCache, DiscoveryClient, DiscoveryError, EgressPolicy } from '@clearproof/proof';

const info = await discoverVASP('exchange.example.com');
// Fetches https://exchange.example.com/.well-known/clearproof.json
```

## ARTIFACT REQUIREMENTS

The SDK has **no baked-in artifacts**. Callers of `verifyPilotProof` supply the verification key.

`@clearproof/circuits` publishes Circom sources only. It does not ship WASM, proving keys, or verification keys. In this repository, `scripts/test_development_circuits.py` writes matching development artifacts. Development artifacts are **not** safe for production. An approved artifact path is still an open decision (ADR 0004).

## CONVENTIONS

- Keep the SDK **dumb** about circuit logic. Pilot signal indices come from `generated-signals.ts`.
- Error messages should be actionable for integrators ("proofExpiresAt must be greater than..."), not internal circuit details.
- Discovery is best-effort and self-declared. Apply your own recipient-authorization policy before trusting a discovered key.
- Cache in `discovery.ts` is in-memory only (per-process). Use `clearDiscoveryCache()` in tests.

## ANTI-PATTERNS

- **NEVER** hardcode artifact paths inside this package. Paths are always caller-supplied.
- **NEVER** reintroduce local proving or verification of the retired legacy 16-signal profile.
- **NEVER** add heavy business logic (tier calculation, sanctions tree building, etc.) to this package. It belongs in Python or the contracts.
- **NEVER** assume the well-known discovery response is authoritative without additional verification.

## TESTING

- Run with `npm test` (vitest) inside the package or via turbo from root. `npm run test:coverage` enforces 100% lines/branches/functions/statements.
- Most tests should focus on response validation and offline verification, not on actual proving (which is slow and requires artifacts).

## COMMANDS (from package root)

```bash
npm run build          # tsc → dist/
npm test               # vitest run
```

## NOTES

- The pilot modules are API clients that validate response shape; they make no authorization decision of their own.
- When the pilot public signal order changes, regenerate `generated-signals.ts` and the Python constants together; `authorization.ts` exports the pilot indices it reads.
- Discovery feature was added later and is deliberately decoupled from the proving path.
