# Try Clearproof from a source checkout

Choose a path by what you need to inspect. Neither path establishes production
assurance, real customer acceptance or legal compliance.

## Quick Node-only sandbox

Install Git, Node 22.12+ and npm. From a fresh checkout:

```bash
git clone --branch main https://github.com/repfigit/clearproof.git
cd clearproof
npm exec --yes --package=npm@11.9.0 -- npm ci
npm run build
node packages/cli/dist/index.js sandbox
```

The sandbox runs a synthetic two-VASP exchange with zero real PII: it signs and
verifies a TRP-v3 request and response, builds and verifies a supervisor pack,
and confirms that a tampered pack is rejected. It needs no Circom, PostgreSQL,
Python or proving key, and it generates no proof.

The former quick path (`scripts/inspect_example.mjs` over the committed
`tests/vectors/compliance/` fixture, and `clearproof demo`) was removed when the
legacy 16-signal profile was retired. That profile was unsound against an
untrusted prover: the wallet hash and amount were free private inputs and the
credential circuit had no issuance-tree check. Its proofs are not evidence.

## Complete current pilot

Follow [local pilot acceptance](local-pilot-acceptance.md) for locked installation,
Circom 2.2.2, PostgreSQL 18 and the pinned public powers-of-tau download. That
workflow builds real unapproved artifacts outside the checkout and exercises
the eight-signal `pilot-transfer-v3` path, encrypted PostgreSQL records,
observations, counterparty scenarios and offline historical review.

Before creating the owned database and local EVM:

```bash
.venv/bin/python scripts/test_pilot_local.py /absolute/development-artifacts/pilot \
  /absolute/new-pilot-run --postgres-bin /usr/lib/postgresql/18/bin --preflight
```

Preflight requires a new output path but does not create it. It checks Python
dependencies, Node/Hardhat, built CLI, PostgreSQL version and executable access,
then runs the artifact doctor in both modes. The development profile must pass;
production use must fail. Remove `--preflight` to run acceptance with the same
arguments. The normal run repeats preflight before creating any output or service.
Read `pilot/run.json` only after success. Its report-only hash inventory is local
integrity evidence, not a signed authenticity or clean-environment attestation.

## Recover a failed complete run

1. For dependency or version errors, repeat the locked install and workspace
   build from the same checkout, select the correct interpreter and PostgreSQL
   binaries, then rerun preflight. Preflight failure starts no service.
2. For artifact or pin rejection, restore the complete matching development
   bundle or regenerate into a new directory. Preserve the exact bundle used
   by retained reports. Never edit a manifest pin to conceal a mismatch.
3. After an acceptance failure, the runner attempts to stop both owned services.
   If it reports PostgreSQL cleanup failure, inspect only that run's private
   setup log and cluster state. If that cluster is still running, stop it with
   `pg_ctl -D /absolute/failed-run/postgres -m immediate -w stop`, using the same
   PostgreSQL binaries. Do not stop unrelated databases or EVM processes.
4. Keep partial output private, correct the failure and choose a new run path.
   Existing directories are never reused; no successful inventory is published
   for a failed run. Keep database/logs and `pilot/private/` out of shared reports.

## Explore the API and current SDK

See the hosted [quickstart](https://docs.clearproof.world/docs/quickstart) for a
disposable loopback API, generated `/openapi.json`, and offline schema export
without application startup. The schema documents implementation shape, not
configured trust or production readiness. `/health` reports process liveness.
API-key pilot access needs operator-selected tenant, actor and role settings.

Open the [committed OpenAPI document](../../specs/openapi-pilot-v1.json) to
inspect the API without credentials. To check it against the installed Python
application, run these commands from the repository root after dependency setup.

```bash
uv run python scripts/export_openapi.py --check
uv run python scripts/export_openapi.py --output /tmp/clearproof-openapi.json
```

For a private JSON operation, follow the `requestBody.content.application/json.schema`
reference to `components.schemas`. The `x-max-body-bytes` extension counts
encoded bytes, including JSON escaping and whitespace. Keep private selectors
in the body and use synthetic inputs in interactive documentation.

| Endpoint | Body limit | Result |
| --- | ---: | --- |
| `POST /pilot/proof/inspect` | 16,384 bytes | Checks the proof against current state |
| `POST /pilot/proof/evaluate` | 16,384 bytes | Adds policy evaluation using retained fact IDs |
| `POST /pilot/proof/observe` | 16,384 bytes | Records an observation without consuming authorization |
| `POST /pilot/proof/authorize` | 16,384 bytes | Consumes a successful local authorization once, or returns the original receipt on an exact retry |

For these four operations, `proof_json` is a JSON **string** and
`public_signals` contains eight decimal strings in the current profile order.
Authorization does not settle funds. A retry receipt describes the original
decision and cannot establish current validity.

Private uploads can return HTTP 408 on timeout, 413 above the byte limit or
422 for invalid input. Schema validation alone cannot check signatures, trust,
expiry or policy. For signed webhooks, send the exact signed bytes and the
headers listed in the operation. Reformatting JSON can invalidate a signature.

Start with [current SDK inspection](https://docs.clearproof.world/docs/sdk):
`inspectCurrentProof` needs `proof:inspect` and `evidence:decrypt`, leaves
authorization unconsumed and uses the selected API as its trust boundary.
An independently configured target and current retained state are prerequisites.
