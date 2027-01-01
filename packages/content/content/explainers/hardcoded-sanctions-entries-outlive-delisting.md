---
id: UP-EX-019
title: A hardcoded sanctions entry outlives its delisting
date: 2026-12-28
publishAfter: 2026-12-28T00:00:00Z
sourceCommit: b8dde3c00313eeaef374363c6d428f519c3cc4d7
claimRefs:
  - scripts/build_sanctions_tree.py
  - scripts/publish_pilot_sanctions_head.py
  - tests/unit/test_sanctions_sources.py
  - tests/unit/test_publish_pilot_sanctions_head_script.py
  - CHANGELOG.md
status: approved
summary: A screening list that ships with hardcoded defaults freezes two errors at once: addresses that left the source feeds stay screened, and a silent partial-source failure can look like a fresh build. This explainer walks the December 2026 change that made Clearproof's sanctions list live-feed-only — 13 stale entries including the delisted Tornado Cash contracts dropped out, the snapshot went from 142 to 129 addresses with none added, and an empty SDN feed now fails the build instead of quietly shrinking the tree.
canonical: /explainers/hardcoded-sanctions-entries-outlive-delisting
templateVersion: explainer-v1
---

Sanctions screening can fail in two directions. Under-blocking is the obvious
one: an address that should be screened is not, and a transfer goes through
that should have been stopped. Over-blocking is quieter: an address stays
screened long after the sanction was lifted, and a counterparty keeps getting
refused for a restriction that no longer exists. Both directions are
compliance failures. A hardcoded fallback list is one of the few design
choices that produces both at once — it delays under-blocking fixes and
guarantees over-blocking drift, because nothing in a bundled constant ever
learns that the world changed.

This explainer walks the December 2026 change in Clearproof's sanctions
pipeline that removed the hardcoded fallback entirely, and the companion rule
that turns an unexpectedly empty feed into a build failure rather than a
fresh-looking, nearly-empty list.

## The bug: 13 addresses that would not leave

Until [PR #215](https://github.com/repfigit/clearproof/pull/215) (merged
2026-12-26), the sanctions builder merged a hardcoded OFAC address list into
every build. The published v0.12.1 release notes originally described the
snapshot as 142 unique addresses. A
[correction published with the release notes](https://github.com/repfigit/clearproof/blob/c4221e885568758206ded98afdaa6a0e87f7d292/packages/content/content/updates/2026-12-16-v012-release.md)
records what that number actually contained: 13 of those addresses were no
longer in the OFAC or EU feeds at all — they survived only because of the
hardcoded list, including the delisted Tornado Cash smart contracts. The
corrected snapshot on `main` has 129 unique addresses, and every one of the
13 removals came from a real feed; nothing was added.

The mechanics of the failure are worth naming because they generalize. A
hardcoded entry enters a build with the authority of source data but without
any of its lifecycle. When OFAC or the EU delists an address, the public
feeds drop it on their next publication — and a live-feed-only pipeline
drops it on its next daily run. A hardcoded merge silently undoes that:
the address keeps matching, every downstream screening decision keeps
citing a list that no longer exists at the source, and nothing in the
artifact's provenance distinguishes the stale entries from the current
ones. Delisting propagation is not an optional feature of a screening
pipeline; it is the pipeline.

## The change: live feeds only, and no silent partial source

[The builder](https://github.com/repfigit/clearproof/blob/b8dde3c00313eeaef374363c6d428f519c3cc4d7/scripts/build_sanctions_tree.py)
now has exactly one live path and one development path, and they cannot
contaminate each other.

**Live builds use feed addresses only.** The offline address table is
synthetic and unlisted, and the source comment states the rule that motivated
the change: a hardcoded entry outlives its delisting. Live runs extend the
address list exclusively from fetched feeds.

**An empty result is a failure.** The OFAC SDN feed is the primary source of
EVM addresses in the current feed set — the consolidated SLS list contributes
zero crypto addresses today by format, which makes a parsed-but-empty SDN
response the exact failure mode that matters. Since PR #215, an SDN XML that
validates structurally but yields no EVM addresses raises
`OFAC SDN XML contains no EVM addresses`, and that error propagates like any
other feed failure: the build prints which feeds did not fetch cleanly and
exits nonzero without writing an artifact. The point of the rule is the
distinction between "the feed says zero" and "the feed did not answer" — the
first is data, the second is an outage, and before this change a partial
outage could masquerade as data as long as some other feed had addresses.
[The test](https://github.com/repfigit/clearproof/blob/b8dde3c00313eeaef374363c6d428f519c3cc4d7/tests/unit/test_sanctions_sources.py)
`test_live_build_fails_when_only_the_sdn_feed_has_no_addresses` pins exactly
that case: SDN yields nothing, other feeds yield something, and the build
must fail anyway.

**Offline means synthetic, and synthetic never publishes.** The `--offline`
flag builds from synthetic development addresses only — never real ones —
and
[the publication tool](https://github.com/repfigit/clearproof/blob/b8dde3c00313eeaef374363c6d428f519c3cc4d7/scripts/publish_pilot_sanctions_head.py)
refuses any artifact whose provenance records an offline build before it
makes a single RPC call.
`test_offline_artifact_is_rejected_before_rpc` asserts the refusal happens
with zero provider calls. A development tree and a production tree are
different objects, and the boundary is checked at the moment of publication,
not left to operator memory.

**Failures do not clobber.** A live run in which any feed fails aborts
without overwriting the existing committed list
(`test_live_feed_failure_aborts_without_overwriting_existing_list`), and the
committed artifact is checked for canonical form
(`test_committed_address_list_is_canonical`). The last good list stays in
place while the broken run is investigated — the failure mode is a red build,
not a mutated tree.

## What changes operationally

Removing 13 stale entries changes the address list digest, which changes the
pilot sanctions tree root. That is the system working: a tree root that did
not move when its source list lost 13 addresses would be a hash of something
other than the list. Each pilot deployment requires separate approval and
publication of its new sanctions head, by design — the
[build script version](https://github.com/repfigit/clearproof/blob/b8dde3c00313eeaef374363c6d428f519c3cc4d7/CHANGELOG.md)
was bumped to 2.1.0, and the publication step remains human-confirmed rather
than automated, consistent with the credential-boundary explainer's note that
the on-chain part is deliberately manual.

## What an evaluator should ask

The transferable questions are about any screening system, not just this
pipeline. First, does any bundled or default deny-list enter production
screening, and if so, what mechanism ever removes an entry from it? Second,
when a source feed returns a valid document containing no data, does the
system treat that as a fact about the world or as a failure of the feed —
and which feeds are load-bearing enough that their emptiness is itself the
alarm? Third, can development or synthetic data reach a production artifact,
and is that boundary enforced by the publishing tool or by whoever happens
to be running the command?

In Clearproof's current design the answers are structural: the only
non-feed addresses in a build are synthetic, marked as such in provenance,
and refused at publication; an empty primary feed fails the build; and a
failed build leaves the previous list untouched. The stale 13 are gone not
because someone cleaned them up, but because nothing is capable of carrying
them anymore.
