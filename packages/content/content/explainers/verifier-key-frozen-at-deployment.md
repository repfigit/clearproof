---
id: UP-EX-017
title: The pilot verifier's acceptance criteria are frozen at deployment
date: 2026-12-07
publishAfter: 2026-12-07T00:00:00Z
sourceCommit: 37ad763bf2efdadca047f458bc27c544a4ec9330
claimRefs:
  - packages/contracts/contracts/PilotGroth16Verifier.sol
  - packages/contracts/contracts/PilotCurrentRegistry.sol
  - packages/contracts/scripts/pilot-deployment.ts
  - packages/contracts/test/PilotGroth16Verifier.test.ts
status: approved
summary: Since the November 2026 audit-fix release, the pilot Groth16 verifier stores its verification key in EVM immutable slots. Once a verifier is deployed, what it accepts can no longer be changed silently — but immutability is not approval, and the key still needs independent review.
canonical: /explainers/verifier-key-frozen-at-deployment
templateVersion: explainer-v1
---

A Groth16 verifier contract embeds a verification key: the specific set of
curve points that defines which proofs it will accept. Change the key and the
same proof bytes go from valid to invalid. That makes the key's storage one of
the most consequential implementation details in a verification system, and it
is worth reading how Clearproof's pilot verifier handles it.

## What changed in the November 2026 audit fixes

Before the audit-fix release, the
[pilot verifier](https://github.com/repfigit/clearproof/blob/main/packages/contracts/contracts/PilotGroth16Verifier.sol)
held its `VerificationKey` struct in a plain private storage slot. The key was
set in the constructor and there was no setter, but the storage itself was
writable at the EVM level. The audit-fix release rewrote the contract to copy
every key coordinate — alpha, beta, gamma, delta, and the nine `ic` points for
the eight public signals — into Solidity `immutable` variables at construction.
After deployment, those slots are part of the contract's bytecode-level
constants. There is no transaction that can overwrite them.

The verifier's other metadata was already immutable and stays that way: the
keccak `verificationKeyCommitment`, the operator-reviewed
`artifactManifestDigest`, the `proofProfile` constant (`pilot-transfer-v3`)
and the `assurance` constant (`development-unapproved`).

## What a mutable key would have allowed

This is not a hypothetical concern unique to this codebase. A verifier whose
key lives in writable storage — even with no setter — can have that storage
changed by any code path that gains the right privileges or by a later
upgrade of the contract itself. A silent key swap does not look like an
attack: every proof submitted after the swap simply starts failing, or worse,
a different key starts accepting proofs the original reviewers never
evaluated. Verification outcomes should not depend on state that can change
after the moment a reviewer looked at the deployment.

## How the deployment pins the key end to end

Immutability inside the verifier is one layer. The
[pilot deployment script](https://github.com/repfigit/clearproof/blob/main/packages/contracts/scripts/pilot-deployment.ts)
surrounds it with a reviewable chain of custody:

- The operator passes `PILOT_MANIFEST_DIGEST` — the digest of the artifact
  manifest they reviewed — and the script recomputes the manifest digest from
  the bundle rather than trusting the input blindly.
- The script checks the verification key file's SHA-256 and size before
  deploying, and computes the same keccak commitment the contract will store,
  so the recorded manifest and the on-chain commitment can be compared after
  the fact.
- The deployment manifest records the verifier's runtime code hash
  (keccak256), which the registry then pins: `PilotCurrentRegistry` records
  `verifierCodeHash` at construction and reverts if the verifier at the
  registered address no longer matches. A key swap through contract
  replacement fails closed.
- A new key therefore means a new verifier deployment — a new address, a new
  manifest digest, a new recorded artifact — never an in-place change.

The contract test suite covers this: the
[immutable key unit checks](https://github.com/repfigit/clearproof/blob/main/packages/contracts/test/PilotGroth16Verifier.test.ts)
deploy a verifier with a synthetic key, confirm the commitment and manifest
digest are preserved, verify that mutating any coordinate (alpha, beta, gamma,
delta or `ic[0]`) changes the pairing outcome, and enforce field bounds on
proof points and public signals.

## The boundary that remains

Immutable is not the same as approved. The key frozen at deployment is still a
development key: the verifier's `assurance` constant reads
`development-unapproved`, and the contract's own docstring states that key
immutability does not approve the key, reconstruct current statements,
authenticate policy facts or consume nullifiers. Production proving and
verification keys are required to come from a documented multi-party
ceremony. What immutability buys is narrower and still important: once a
reviewer has assessed a specific deployment, the system's acceptance criteria
for that deployment cannot drift underneath them.
