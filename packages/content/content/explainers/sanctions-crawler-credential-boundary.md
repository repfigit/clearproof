---
id: UP-EX-018
title: Keeping crawler credentials out of a published sanctions pipeline
date: 2026-12-21
publishAfter: 2026-12-21T00:00:00Z
sourceCommit: 93d2bcc43c4bae52cac58a08440fcf8db9e7077f
claimRefs:
  - scripts/build_sanctions_tree.py
  - .github/workflows/sanctions-update.yml
  - tests/unit/test_sanctions_sources.py
  - .github/BRANCH_PROTECTION.md
status: approved
summary: A sanctions pipeline that records where its data came from is also a system that can leak how it got there. This explainer walks the December 2026 change that separates request identity from published provenance in Clearproof's sanctions build — token-bearing URLs never reach the source manifest, login-walled responses are detected explicitly, and a feed that does not validate writes no artifact.
canonical: /explainers/sanctions-crawler-credential-boundary
templateVersion: explainer-v1
---

Sanctions screening pipelines fetch nominally public lists. In practice
"public" rots: download endpoints expire their tokens, start returning a login
page instead of XML, and the person operating the pipeline fixes it by pasting
a working URL into configuration. For most systems that is a harmless
workaround. For Clearproof it is not, because the sanctions pipeline publishes
its own provenance — and a configuration URL that carries a session token
would otherwise end up in a committed, public artifact.

This explainer walks the December 2026 change that keeps those two worlds
separate: where the credential boundary sits, how a login-walled response is
detected, and why a feed that fails validation writes nothing at all.

## The manifest is a published artifact

The sanctions builder,
[`scripts/build_sanctions_tree.py`](https://github.com/repfigit/clearproof/blob/93d2bcc43c4bae52cac58a08440fcf8db9e7077f/scripts/build_sanctions_tree.py),
fetches the OFAC SDN and consolidated XML and the EU full sanctions list XML,
normalizes addresses, and writes an artifact whose `source_manifest` records
per-source facts: status code, content length, SHA-256 digest,
`Last-Modified`, and a source label. That manifest is committed to the
repository so any builder can be compared against the published address list.

Anything recorded in that manifest is therefore a disclosure. A fetch URL is
routinely a bearer credential: operators work around decaying public access by
configuring a crawler or authenticated download URL, and those URLs embed
tokens in their query strings. If the manifest recorded the request URL
verbatim, the next daily run would commit the credential to a public
repository — right after the person solving the access problem had done
exactly what the fix required.

The EU endpoint makes this concrete. The de-facto public download URL is a
webgate address with a token in its query string (`?token=dG9rZW4tMjAxNw` —
base64 for `token-2017`). From December 17 to 21, 2026 that URL stopped
working from CI and the daily sanctions-update run failed. Once PR #213
landed, the run reported the cause as HTTP 401. Access returned on December
22 without a configured crawler URL. Failing was correct — the pipeline
wrote no artifact — but an outage like this is also the point where an
operator pastes a token-bearing URL into configuration. The design
assumes that operator does the right thing; PR #213 makes the design enforce
it.

## The change: request identity stays with the request

[Pull request #213](https://github.com/repfigit/clearproof/pull/213)
("fix: support EU sanctions crawler access and identify login responses", merged
2026-12-20) moves the credential boundary in three layers.

**Configuration scope.** In the
[workflow](https://github.com/repfigit/clearproof/blob/93d2bcc43c4bae52cac58a08440fcf8db9e7077f/.github/workflows/sanctions-update.yml),
the `EU_SANCTIONS_URL` secret is passed as an environment variable to the
build step and nothing else. Downstream steps — the pilot tree derivation and
verification, the digest recording, the artifact upload — see the built
address list, never the request URL.

**Provenance scoping.** In the builder, a configured private endpoint is
recorded in the manifest only as the generic label `"configured EU sanctions
XML"`. The public default records at most the bare webgate endpoint — never
the query string. No code path writes a token-bearing URL into the manifest.

**Diagnostics scoping.** When an EU fetch fails, the error that reaches output
and the returned metadata is one of a few explicit strings: an HTML response (or an
`<!doctype html` / `<html` content prefix, the other shape of a login wall)
produces "EU feed returned HTML instead of XML. Check EU Login and the
EU_SANCTIONS_URL secret."; HTTP 401 and 403 produce "Check the
EU_SANCTIONS_URL crawler secret."; malformed XML produces its line and column;
any other exception is recorded
as its type name only. The last one matters because httpx exception messages
interpolate the full requested URL — recording the message would record the
token. The label or bare endpoint is safe; the exception text is not.

The behavioral edge is pinned in
[`tests/unit/test_sanctions_sources.py`](https://github.com/repfigit/clearproof/blob/93d2bcc43c4bae52cac58a08440fcf8db9e7077f/tests/unit/test_sanctions_sources.py):
`test_eu_configured_url_is_request_only` configures a synthetic token-bearing
URL, forces a read timeout whose exception message contains the full URL, and
asserts the token appears in neither the standard output nor the returned
metadata. The secret is a secret even in the failure path.

## Validate before writing

The other half of the change is that access failures cannot turn into a green
artifact. Every fetched feed must pass structural XML checks before any
address is extracted, and a source that fails records an explicit error and
contributes nothing. There is no path where a login page is parsed down to
"0 sanctioned addresses" and quietly shipped as a fresh, reproducible-looking
tree. Since [PR #215](https://github.com/repfigit/clearproof/pull/215), an OFAC SDN
feed that parses but contains no EVM addresses is also a failure. The committed address list, the pilot tree derivation from it, and the
verify step that re-derives the pilot root from the published list all treat
"the feed did not validate" and "the feed is fine" as different outcomes.

One boundary worth noting because it is easy to assume otherwise: none of
this automates the on-chain part. Publishing the pilot sanctions head still
requires a registrar signature and explicit human confirmation — the
workflow comments say so, and the pilot tree build and verification steps run
without the secret at all.

## What an evaluator should ask

The transferable question is not about Clearproof specifically. Any
compliance system that publishes build provenance — digests, manifests,
reproduction instructions — can be asked three things. First, where do the
data-fetch credentials live at the moment a build artifact is committed, and
could a request URL appear in one? Second, what happens when a source
develops an access wall mid-operations: does the pipeline produce a stale but
plausible artifact, or an explicit red run? Third, is the failure diagnosable
by the person fixing it — the December 2026 runs fail with a message that
names the exact missing configuration — without exposing the credential that
would fix it?

In Clearproof's design the answers are now structural rather than a matter of
operator discipline: the secret's scope is a single workflow step, the
manifest's source label is fixed by construction, and the test asserts the
credential never reaches output even on a failure carrying it in its message.
The version that leaks is the one that depends on nobody pasting a URL into a
committed config file — that version no longer exists.
