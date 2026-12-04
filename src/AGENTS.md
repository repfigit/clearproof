# SRC/ AGENTS.md

**Scope:** Python SDK core — FastAPI gateway, protocol models, storage, chain, envelopes, registry.

The legacy 16-signal profile was retired and removed from `src/`: the `/proof/*`, `/credential/*`
and `/metrics` routes, the `CLEARPROOF_ENABLE_LEGACY_API` flag, `ComplianceProof`,
`HybridPayload`, the IVMS101 wrapper, `SnarkJSProver`, the legacy credential/issuer/sanctions
registries, the legacy chain reader/writer, the legacy SAR review/audit log and the legacy
storage stores. It was unsound against an untrusted prover. The legacy tables stay in
`src/storage/database.py` migration history (positional; never remove or reorder entries).

## OVERVIEW
Monorepo Python package (`clearproof`) implementing the ZK Travel Rule compliance engine. FastAPI + psycopg 3 + web3.py + cryptography.

## STRUCTURE
```
src/
├── api/              # FastAPI routes + middleware (/pilot/* routes, health, readiness, auth)
├── protocol/         # Pilot models: credential, transfer, discovery, root snapshots, bridges/
├── storage/          # psycopg 3 async pools: database + migrations, pilot records, issuance Merkle, keyring
├── chain/            # Pilot publishers (checkpoint, sanctions head, quorum), wallet probes, audit mirror
├── sar/              # HPKE v2 recipient envelopes (the only PII envelope)
├── registry/         # Pilot trees (issuance, issuer, sanctions) + Poseidon
├── prover/           # pilot-transfer-v3 witness, artifacts, provers, verifier
├── services/         # Pilot services (proof jobs, authorization, bilateral transport, …)
└── auth/             # SIWE + JWT, tenant principals
```

## WHERE TO LOOK
| Task | Location | Notes |
|------|----------|-------|
| Add new API route | `src/api/routes/` + `src/api/main.py` | Include router, add auth dependency |
| Proof witness / public signals | `src/prover/pilot_compliance.py` | `PUBLIC_SIGNALS` / `PROFILE`; keep in sync with `circuits/` |
| Recipient envelopes | `src/sar/pilot_envelope.py`, `src/sar/hpke_envelope.py` | HPKE v2 |
| New bridge | `src/protocol/bridges/` | TRISA (gRPC), local TRP profile, TAIP-10 — pilot-transfer-v3 payloads only |
| Storage schema | `src/storage/*_schema.py` + `database.py` migrations | Append only; never remove or reorder |
| Chain write | `src/chain/pilot_*.py` | Human-confirmed pilot publications |

## CONVENTIONS
- **Python 3.11+**, ruff (E,F,I,W only), line-length 120
- **Async-first**: Database I/O uses psycopg 3 async connections/pools; chain I/O uses web3 async patterns
- **No raw PII**: All PII flows through HPKE v2 recipient envelopes
- **Bridge protobufs**: Generated files (`*_pb2.py`, `*_pb2_grpc.py`) — NEVER edit manually


## ANTI-PATTERNS
- NEVER bypass `PII_MASTER_KEY` check in `src/api/main.py`
- NEVER resolve ENS names for sanctions — raw hex addresses only
- NEVER store decrypted PII outside encrypted envelope
- NEVER edit generated protobuf files in `bridges/`
- NEVER skip pilot `Kind.Sanctions` head publication after a pilot sanctions tree rebuild
- NEVER reintroduce the retired legacy 16-signal routes or models

## COMMANDS
```bash
# Run dev API
make dev

# All Python tests
make test
make test-unit
make test-integration
make test-compliance

# Lint/format
make lint
make format
```

## NOTES
- API startup fails fast if `PII_MASTER_KEY` invalid (64 hex or ≥32 UTF-8 bytes)
- `HKDF_SALT` / `ALLOW_INSECURE_HKDF_SALT` were removed with the AES-256-GCM v1 envelope (`src/sar/encryption.py`); HPKE v2 is the only PII envelope.
- Sanctions rebuild: `scripts/build_sanctions_tree.py` (address list) → `scripts/build_pilot_sanctions_tree.py` → `scripts/publish_pilot_sanctions_head.py`
- Circuit artifacts path configurable via `CIRCUIT_ARTIFACTS_DIR` env
- TRISA bridge requires `protos/` regeneration via protoc if `.proto` changes
