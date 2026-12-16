# clearproof Specifications

This directory holds the **protocol-facing specifications** — documents that
define interoperability between independent implementations, not just this
repository's internals.

## Lifecycle

Documents declare their status in their heading, front matter or inventory entry.
The intended publication lifecycle is:

| Status | Meaning |
|--------|---------|
| `draft` | Under active change; no compatibility promises |
| `candidate` | Feature-frozen; seeking implementation experience and review |
| `stable` | Versioned; changes only via a new minor/major spec version |
| `deprecated` | Superseded; retained for historical reference |

Versioning follows SemVer semantics for the **document**, independent of the
clearproof software version:

- **MAJOR**: wire-incompatible change (existing conforming implementations break)
- **MINOR**: backward-compatible addition (new optional fields, new capabilities)
- **PATCH**: clarifications, editorial fixes, no behavior change

Any change to a `candidate` or `stable` spec requires:

1. A version bump and dated entry in the spec's own changelog section
2. A note in the repo `CHANGELOG.md` under `[Unreleased]`
3. Review sign-off from a maintainer other than the author (spec changes are
   consensus changes, not code changes)

## Inventory

| Spec | Version | Status | Purpose |
|------|---------|--------|---------|
| [`experimental-hybrid-v1.md`](experimental-hybrid-v1.md) | v1 | draft | Synthetic signed hybrid HPKE packet outside the pilot |
| [`well-known-clearproof.md`](well-known-clearproof.md) | 0.4.0 profile | development | Exact-identity discovery, HPKE keys and connection/egress policy |
| [`transfer-evidence-v1.md`](transfer-evidence-v1.md) | v1 | development | Canonical transfer, verification context, projection and separated evidence results |
| [`pilot-transfer-v3.md`](pilot-transfer-v3.md) | v3 profile | development | Current eight-signal credential-bound proof statement with production tree depths (32/20/20) |
| [`pilot-transfer-v2.md`](pilot-transfer-v2.md) | v2 profile | historical | Same signals with depth-8 trees; superseded by v3 |
| [`pilot-policy-v1.schema.json`](pilot-policy-v1.schema.json) | v1 schema | development | Bounded policy document structure, not legal approval |
| [`history-reviewer-v1.schema.json`](history-reviewer-v1.schema.json) | v1 schema | development | Independently configured offline historical reviewer inputs |
| [`specs.md`](specs.md) | — | internal | Agentic implementation specification (design doc, not an interop spec) |

Development entries describe locally implemented profiles and do not imply
candidate/stable status or third-party conformance. See the
[pilot compatibility matrix](../docs/operations/pilot-compatibility.md) for
software, discovery, proof, envelope, observation and storage boundaries.

## Recipient Envelope Format

The former hybrid payload (legacy 16-signal proof + AES-256-GCM v1 PII envelope,
`src/protocol/hybrid_payload.py`) was removed. Transfer information now travels
only in HPKE v2 recipient envelopes (`src/sar/hpke_envelope.py`,
`src/sar/pilot_envelope.py`) bound to `pilot-transfer-v3` evidence; see
[`transfer-evidence-v1.md`](transfer-evidence-v1.md) and
[`well-known-clearproof.md`](well-known-clearproof.md). Promoting the envelope to
a standalone versioned spec is a tracked roadmap item.

## Long-Term Home

These specs are intended to graduate to a standalone, implementation-neutral
specification repository once they reach `candidate` status, so that
counterparty implementations do not need to reference this codebase. Until
then, this directory is the single source of truth.
