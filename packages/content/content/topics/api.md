---
title: API Reference
category: reference
order: 5
cli-topic: api
---

# API reference

The Python API (FastAPI) is a development component in the source checkout, reviewed October 5, 2026. It is not part of the published npm packages. Use the running application's [local OpenAPI UI](http://localhost:8000/docs) for exact request and response schemas.

Protected routes require the configured authentication. Pilot routes also require an authenticated tenant principal with explicit roles and issuer scope; there is no implicit administrator override. PostgreSQL, storage keys and tenant trust configuration are required for the pilot routes. See [deployment](/docs/deployment).

## Pilot routes

| Route | Purpose |
| --- | --- |
| `POST /pilot/credential/enroll` | Enroll a credential with the holder wallet's signed consent |
| `POST /pilot/credential/list` | Discover enrolled credential IDs with bounded live eligibility pages |
| `POST /pilot/credential/backfill` | Admin validates and indexes one page of retained enrollment |
| `POST /pilot/credential/revoke` | Revoke an enrolled credential permanently |
| `POST /pilot/policy/approve` | Approve a reviewed policy version (activation is a separate step) |
| `POST /pilot/policy/activate` | Activate an approved policy for its scope with transactional WORM audit logging |
| `POST /pilot/policy/diff` | Compare a proposed policy against supplied cases |
| `POST /pilot/policy/diff/stored` | Compare a proposed policy against retained evidence |
| `POST /pilot/proof/inspect` | Read-only inspection of a current proof against current state; never consumes |
| `POST /pilot/proof/jobs`, `GET /pilot/proof/jobs` | Admit an encrypted proving job (`202`) or list recent tenant job metadata |
| `GET /pilot/proof/jobs/{job_id}` | Read an owned job and a completed proof only while its statement remains current |
| `POST /pilot/proof/jobs/{job_id}/cancel`, `/retry` | Cancel owned work or retry within its original deadline and three-claim limit |
| `POST /pilot/proof/evaluate` | Explained policy evaluation of a current proof |
| `POST /pilot/proof/authorize` | Consume one authorization after an `ALLOW`, sealing information to the recipient |
| `POST /pilot/proof/observe` | Record a non-authorizing observation |
| `POST /pilot/proof/observations/read`, `/list`, `/report` | Read observations and cohort reports |
| `POST /pilot/events/ingest` | Ingest signed custody, counterparty or chain events |
| `POST /pilot/events/investigate` | Transfer investigation timeline |
| `POST /pilot/events/queue` | Paginated investigation queue |
| `POST /pilot/fireblocks/{integration_id}` | Verify and retain a signed Fireblocks notification from a tenant relay |
| `GET /pilot/usage` | Retained record counters (not billable charges) |
| `GET /pilot/readiness/{capability}/{target_id}` | Tenant-scoped configuration preflight for `inspection`, `proving`, `runtime`, `kms`, `bilateral`, `custody`, or `quorum`; no proof work or consumption |
| `POST /pilot/profiles`, `/pilot/profiles/read` | Create, update or read encrypted tenant trust profiles |
| `POST /pilot/sessions`, `/pilot/sessions/read` | Create or inspect dynamic per-transfer sessions bound to a tenant trust profile |
| `POST /pilot/bilateral/send`, `/pilot/bilateral/probe`, `/pilot/bilateral/receive` | Deliver, probe peer trust/HPKE continuity, or receive signed peer-to-peer HTTP TRP-v3 `pilot-transfer-v3` evidence and HPKE v2 envelopes |
| `POST /pilot/audit/append`, `/pilot/audit/verify`, `/pilot/audit/export` | Append to the tenant WORM hash-chained audit ledger, verify chain integrity, or export a signed SAR-redacted FATF supervision pack |
| `POST /pilot/evidence/export` | Export an HPKE-encrypted authorization evidence bundle for an approved offline reviewer |
| `POST /pilot/custody/{integration_id}` | Verify and retain a signed generic custody webhook notification (BitGo, Anchorage, Coinbase Prime, custom) |
| `POST /pilot/admin/api-keys`, `GET /pilot/admin/api-keys` | Create or list durable RBAC-scoped tenant API keys (`tenant:admin`) |
| `POST /pilot/admin/api-keys/{key_id}/revoke`, `/rotate` | Revoke or atomically rotate a tenant API key (`tenant:admin`) |
| `POST /pilot/roots/quorum-publish`, `GET /pilot/roots/quorum-status` | Publish an N-of-M operator-attested root snapshot (with automatic disagreement halt) or inspect tenant quorum policies and latest root heads |
| `POST /pilot/sanctions/rescreen` | Re-screen active tenant enrollments and transfer sessions against updated raw hex sanctions addresses (`tenant:admin`) |

Proving jobs require explicit `proof:generate`, `policy:read` and `evidence:decrypt` roles, PostgreSQL and an independently configured worker. The API does not start a prover. Queue limits apply across workers; a full queue returns `429` with `Retry-After`. A running cancellation keeps its slot until cleanup is acknowledged. Completed results are rechecked against current enrollment, policy, approved roots and time before retrieval; completion never consumes authorization. See the [proving jobs runbook](https://github.com/repfigit/clearproof/blob/main/docs/operations/pilot-proving-jobs.md) for configuration, retry and recovery.

Inventory discovery requires exact issuer scope, `credential:issue` and `evidence:decrypt`. It returns at most 64 opaque credential IDs and current eligibility flags, with an `after` cursor; it does not publish roots or consume authorization. The issuer and cursor belong in the private request body. Legacy records require explicit admin backfill. Sources above 256 leaves are retained as authenticated encrypted pages; the current issuance circuit remains depth 32. The 1,024-record construction guard is not an operating capacity claim. See the [inventory and backfill runbook](https://github.com/repfigit/clearproof/blob/main/docs/operations/pilot-enrollment-inventory.md).

Current pilot pairing is capped at two active Node processes per Python process, shared across targets. Saturation returns `503` with `Retry-After: 1` from inspection, evaluation, observation and authorization; it makes no proof-validity decision. Retry observations/authorizations with the same idempotency key after backoff. Slots remain occupied through runtime cleanup. Multiple API workers multiply this local cap; the server/proxy must separately bound incoming requests. The [measured pairing capacity](https://github.com/repfigit/clearproof/blob/main/docs/benchmarks/2026-10-05-pilot-pairing.md) is synthetic pairing-only evidence, separate from proving and end-to-end service capacity.

## Wallet ownership extension

| Route | Purpose |
| --- | --- |
| `POST /wallet/ownership/challenge` | Five-minute signing challenge for an enrolled credential; EIP-4361 when `PILOT_SIWE_DOMAIN` is set, otherwise the canonical Clearproof message |
| `POST /wallet/ownership/verify` | Verify an EOA EIP-191 or smart-account ERC-1271/ERC-6492 signature; issue a 24-hour attestation |
| `GET /wallet/ownership/attestations/{attestation_id}` | Current attestation eligibility |
| `POST /wallet/ownership/revoke` | Revoke an attestation |
| `POST /wallet/ownership/delegation-check` | Force an immediate EIP-7702 delegation re-check |
| `GET /wallet/ownership/evidence/{attestation_id}` | Supervisor-readable evidence export for one verification |
| `POST /wallet/ownership/credential` | Issue the optional versioned extension credential |

The extension circuit is staged; no deployed verifier accepts it. See the [wallet ownership guide](https://github.com/repfigit/clearproof/blob/main/docs/internal/WALLET_OWNERSHIP.md).

## Shared and legacy routes

| Route | Purpose |
| --- | --- |
| `GET /health` | Process liveness, not pilot readiness |
| `GET /metrics` | Operational counters |
| `GET /.well-known/clearproof.json` | Discovery metadata: exact `did:web` identity and HPKE key |
| `GET /auth/nonce`, `POST /auth/verify` | SIWE challenge and verification |
| `POST /credential/issue`, `POST /credential/revoke` | Legacy development credentials |
| `POST /proof/generate`, `POST /proof/verify` | Legacy 16-signal demo proof generation and verification |

The legacy routes serve the demo profile. A legacy proof is never current pilot authorization.

## Limits

A `usage:read` principal can request readiness for its own configured target. The report is configuration preflight: database/schema, active-key self-test and loaded target binding/freshness. It performs no proof work, retained-current-state check or consumption. See [readiness scope and recovery](https://github.com/repfigit/clearproof/blob/main/docs/operations/pilot-readiness.md).

A successful response is not legal compliance, settlement or a live counterparty's acceptance. Inspection and observation results never authorize a transfer. Only `/pilot/proof/authorize` consumes an authorization, and only after an `ALLOW`. See [architecture](/docs/architecture) and [security](/docs/security).
