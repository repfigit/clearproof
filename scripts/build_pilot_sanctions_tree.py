#!/usr/bin/env python3
"""Build the pilot-transfer-v3 raw-address sanctions tree (``PilotSanctionsTree``).

``build_sanctions_tree.py`` fetches and normalizes the feeds into an address list.
This script derives the pilot tree (depth 20, key-sorted raw EVM addresses
between the ``0`` and ``2^160`` sentinels) from the same normalized feed output,
reusing that script's fetchers and ``normalize_address``. ENS names are never
resolved: only raw hex addresses become leaves.

Inputs (choose one):
    default            ``artifacts/sanctions_tree.json`` written by build_sanctions_tree.py
    --input PATH       another address-list artifact (uses its ``sorted_addresses``)
    --fetch            fetch OFAC/EU feeds directly with the build_sanctions_tree.py fetchers
    --fetch --offline  only synthetic addresses (development)

Output: ``artifacts/pilot_sanctions_tree.json`` with the root, source digest and the
full sorted address list, so an auditor can rebuild the tree and check ordering:

    uv run python scripts/build_pilot_sanctions_tree.py --verify

Building never publishes. Publishing the root as a ``Kind.Sanctions`` checkpoint is
a separate, human-confirmed step: ``scripts/publish_pilot_sanctions_head.py``.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any

import httpx

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from scripts import build_sanctions_tree as feeds  # noqa: E402
from src.registry.pilot_sanctions import PilotSanctionsTree  # noqa: E402

# Increment on any change to input selection, normalization or artifact layout.
BUILD_SCRIPT_VERSION = "1.3.0"  # 1.3.0: live fetches use feed addresses only; empty input is refused
DEFAULT_INPUT = feeds.OUTPUT_PATH
DEFAULT_OUTPUT = os.path.join(feeds.ARTIFACTS_DIR, "pilot_sanctions_tree.json")


def canonical_addresses(raw: list[str]) -> list[str]:
    """Normalize with the feed rules, dedupe and reject anything not a nonzero raw address."""
    if type(raw) is not list or any(type(address) is not str for address in raw):
        raise ValueError("Expected a list of address strings")
    normalized = sorted({feeds.normalize_address(address) for address in raw})
    for address in normalized:
        # Raises for non-hex or zero addresses; the pilot tree has no name resolution path.
        PilotSanctionsTree.address_key(address)
    return normalized


def load_address_list(path: str) -> tuple[list[str], dict[str, Any]]:
    with open(path, "rb") as handle:
        raw = handle.read()
    data = json.loads(raw)
    addresses = data.get("sorted_addresses") if type(data) is dict else None
    if type(addresses) is not list:
        raise ValueError("Sanctions address list has no sorted_addresses list")
    manifest = data.get("source_manifest") or {}
    if manifest.get("normalization_spec", {}).get("ens_resolution", "never") != "never":
        raise ValueError("Sanctions address list was not built from raw addresses only")
    return addresses, {
        "kind": "sanctions-address-list",
        "path": os.path.relpath(path, feeds.PROJECT_ROOT),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "address_list_digest": data.get("address_list_digest"),
        "feed_build_script_version": manifest.get("build_script_version"),
        "fetch_timestamp": manifest.get("fetch_timestamp"),
        "sources": manifest.get("sources"),
    }


async def fetch_addresses(offline: bool) -> tuple[list[str], dict[str, Any]]:
    addresses: list[str] = []
    sources: dict[str, Any] = {}
    if offline:
        addresses.extend(feeds.OFFLINE_SYNTHETIC_ADDRESSES)
        sources["offline_synthetic"] = {"addresses_found": len(addresses)}
    else:
        async with httpx.AsyncClient(
            headers={"User-Agent": "clearproof-sanctions-fetcher/1.0"}, follow_redirects=True
        ) as client:
            for name, fetcher in (
                ("ofac_sdn_xml", feeds.fetch_ofac_sdn_xml),
                ("ofac_consolidated_xml", feeds.fetch_ofac_consolidated_xml),
                ("eu_sanctions_xml", feeds.fetch_eu_sanctions_xml),
            ):
                found, metadata = await fetcher(client)
                addresses.extend(found)
                sources[name] = metadata
    return addresses, {
        "kind": "offline" if offline else "live-feeds",
        "fetch_timestamp": datetime.now(timezone.utc).isoformat(),
        "sources": sources,
    }


# Same floor as scripts/sanctions_tree_diff.py applies to the feed address list.
MAX_ADDRESS_DROP_FRACTION = 0.5


def failed_sources(provenance: dict[str, Any]) -> list[str]:
    """Names of feed sources that did not fetch cleanly.

    The feed fetchers record failures in metadata instead of raising, so a feed
    outage would otherwise yield a silently smaller tree.
    """
    sources = provenance.get("sources") or {}
    if type(sources) is not dict:
        return ["<malformed sources>"]
    # build_sanctions_tree.py --offline records sources={"mode": "offline"} instead of per-feed dicts.
    if sources == {"mode": "offline"}:
        return []
    failed = []
    for name, meta in sources.items():
        if type(meta) is not dict:
            failed.append(name)
        elif meta.get("error") or meta.get("fetched") is False:
            failed.append(name)
    return sorted(failed)


def address_change(previous_path: str, addresses: list[str]) -> dict[str, Any] | None:
    """Compare with the previous pilot artifact, if any. Raises ``ValueError`` on an unreadable one."""
    if not os.path.exists(previous_path):
        return None
    with open(previous_path) as handle:
        previous = json.load(handle)
    old = previous.get("sorted_addresses") if type(previous) is dict else None
    if type(old) is not list:
        raise ValueError("Previous pilot sanctions artifact has no sorted_addresses list")
    old_set, new_set = set(old), set(addresses)
    return {
        "previous_count": len(old_set),
        "new_count": len(new_set),
        "added": sorted(new_set - old_set),
        "removed": sorted(old_set - new_set),
    }


def build_artifact(raw: list[str], provenance: dict[str, Any]) -> dict[str, Any]:
    addresses = canonical_addresses(raw)
    if not addresses:
        raise ValueError("Sanctions address list is empty")
    tree = PilotSanctionsTree(addresses)
    return {
        **tree.artifact(),
        "proof_profile": "pilot-transfer-v3",
        "ens_resolution": "never",
        "build": {
            "script_version": BUILD_SCRIPT_VERSION,
            "script_sha256": feeds.sha256_file(os.path.abspath(__file__)),
            "built_at": datetime.now(timezone.utc).isoformat(),
        },
        "input": provenance,
    }


def verify_artifact(path: str) -> PilotSanctionsTree:
    with open(path) as handle:
        return PilotSanctionsTree.from_artifact(json.load(handle))


async def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the pilot raw-address sanctions tree")
    parser.add_argument("--input", default=DEFAULT_INPUT, help="Sanctions address-list artifact to derive from")
    parser.add_argument(
        "--fetch", action="store_true", help="Fetch feeds directly with the build_sanctions_tree.py fetchers"
    )
    parser.add_argument("--offline", action="store_true", help="With --fetch: synthetic development addresses only")
    parser.add_argument("--output", default=DEFAULT_OUTPUT, help="Pilot artifact path to write or verify")
    parser.add_argument("--verify", action="store_true", help="Rebuild the output artifact and check it")
    parser.add_argument(
        "--allow-large-drop",
        action="store_true",
        help="Permit losing more than half of the previous artifact's addresses (reviewed delistings only)",
    )
    args = parser.parse_args(argv)
    if args.offline and not args.fetch:
        parser.error("--offline requires --fetch")
    if args.verify:
        try:
            tree = verify_artifact(args.output)
        except (OSError, ValueError) as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1
        print(f"OK: {len(tree.addresses)} addresses, sorted, root {tree.root}")
        return 0
    if args.fetch:
        raw, provenance = await fetch_addresses(args.offline)
    else:
        raw, provenance = load_address_list(args.input)
    failed = failed_sources(provenance)
    if failed:
        print(f"FAIL: sanctions feed(s) did not fetch cleanly: {', '.join(failed)}; nothing written", file=sys.stderr)
        return 1
    try:
        artifact = build_artifact(raw, provenance)
        change = address_change(args.output, artifact["sorted_addresses"])
    except (OSError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    if change is not None:
        print(f"  Change vs previous: {change['previous_count']} -> {change['new_count']} addresses")
        print(f"    added   {len(change['added'])}: {', '.join(change['added']) or '-'}")
        print(f"    removed {len(change['removed'])}: {', '.join(change['removed']) or '-'}")
        floor = change["previous_count"] * (1 - MAX_ADDRESS_DROP_FRACTION)
        if change["new_count"] < floor and not args.allow_large_drop:
            print(
                f"FAIL: address count dropped more than {MAX_ADDRESS_DROP_FRACTION:.0%} "
                f"({change['previous_count']} -> {change['new_count']}); nothing written. "
                "Re-run with --allow-large-drop only after reviewing the removals.",
                file=sys.stderr,
            )
            return 1
    feeds.atomic_write_json(args.output, artifact)
    print(f"Wrote {args.output}")
    print(f"  Root:      {artifact['root']}")
    print(f"  Addresses: {artifact['address_count']} (depth {artifact['depth']})")
    print("Next: publish a signed sanctions-root approval with scripts/publish_pilot_sanctions_head.py")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
