#!/usr/bin/env python3
"""
Fetch OFAC SDN and EU sanctions lists, extract raw EVM crypto addresses, and write a
deterministic, normalized address list.

Outputs: artifacts/sanctions_tree.json (``clearproof-sanctions-address-list-v1``):
``sorted_addresses`` (lexicographic, deduplicated, lowercase ``0x`` + 40 hex digits),
``address_count``, ``address_list_digest`` and a source manifest. This list is the
input to ``scripts/build_pilot_sanctions_tree.py`` (pilot-transfer-v3), which builds
and publishes the only sanctions Merkle tree. (The retired legacy 16-signal profile's
Poseidon tree, its ``--depth`` option and its leaf-hash test vectors were removed.)

Usage:
    python scripts/build_sanctions_tree.py
    python scripts/build_sanctions_tree.py --offline   # skip HTTP fetches
    python scripts/build_sanctions_tree.py --verify    # re-check the written list

Deterministic guarantee:
    Given the same source files (verified by SHA-256), the same build script
    version and the same normalization spec, any operator produces the same
    address list and digest. ENS names are never resolved.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

import httpx

# ---------------------------------------------------------------------------
# Build script version — increment on any change to normalization or tree logic
# ---------------------------------------------------------------------------

BUILD_SCRIPT_VERSION = "2.0.0"  # 2.0.0: address list only; legacy Poseidon tree removed
ARTIFACT_SCHEMA = "clearproof-sanctions-address-list-v1"

# ---------------------------------------------------------------------------
# Project root / Poseidon helper
# ---------------------------------------------------------------------------

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ARTIFACTS_DIR = os.path.join(PROJECT_ROOT, "artifacts")
OUTPUT_PATH = os.path.join(ARTIFACTS_DIR, "sanctions_tree.json")

# ---------------------------------------------------------------------------
# Data sources
# ---------------------------------------------------------------------------

OFAC_SDN_XML_URL = "https://www.treasury.gov/ofac/downloads/sdn.xml"
# OFAC moved consolidated-list distribution to the Sanctions List Service. The
# legacy cons_advanced.csv no longer exists (404 since 2026-11-13); the SLS
# download endpoint redirects to a signed S3 URL serving CONS_ADVANCED.XML.
# As of the 2026-11-04 issue this file contains no digital-currency feature
# types, so it contributes zero addresses today; the fetcher is kept for
# source-set completeness and picks up any future consolidated crypto entries.
OFAC_CONS_ADVANCED_XML_URL = os.environ.get(
    "OFAC_CONS_ADVANCED_XML_URL",
    "https://sanctionslistservice.ofac.treas.gov/api/download/cons_advanced.xml",
)
# EU FSF requires a stable, well-known public token. Without it the endpoint
# returns 403. The token is base64("token-2017") and has been treated as a
# de-facto public handle by DG FISMA since 2017; OpenSanctions and every
# mainstream open-source sanctions tool use it. If the EU ever rotates it,
# override via the EU_SANCTIONS_URL env var.
EU_SANCTIONS_URL = os.environ.get(
    "EU_SANCTIONS_URL",
    "https://webgate.ec.europa.eu/fsd/fsf/public/files/xmlFullSanctionsList_1_1/content?token=dG9rZW4tMjAxNw",
)

HTTP_TIMEOUT = 60  # seconds

# ---------------------------------------------------------------------------
# Known OFAC-sanctioned crypto addresses (hardcoded fallback)
# ---------------------------------------------------------------------------

KNOWN_OFAC_ADDRESSES: list[str] = [
    "0x8589427373D6D84E98730D7795D8f6f8731FDA16",  # Tornado Cash
    "0x722122dF12D4e14e13Ac3b6895a86e84145b6967",  # Tornado Cash
    "0xDD4c48C0B24039969fC16D1cdF626eaB821d3384",  # Tornado Cash
    "0xd90e2f925DA726b50C4Ed8D0Fb90Ad053324F31b",  # Tornado Cash
    "0xd96f2B1c14Db8458374d9Aca76E26c3D18364307",  # Tornado Cash
    "0x4736dCf1b7A3d580672CcE6E7c65cd5cc9cFBfA9",  # Tornado Cash
    "0xD4B88Df4D29F5CedD6857912842cff3b20C8Cfa3",  # Tornado Cash
    "0x910Cbd523D972eb0a6f4cAe4618aD62622b39DbF",  # Tornado Cash
    "0xA160cdAB225685dA1d56aa342Ad8841c3b53f291",  # Tornado Cash
    "0xFD8610d20aA15b7B2E3Be39B396a1bC3516c7144",  # Tornado Cash
    "0xF60dD140cFf0706bAE9Cd734Ac3683696B445d00",  # Tornado Cash
    "0x179f48C78f57A3A78f0608cC9197B8972921d1D2",  # Blender.io
    "0xb541fc07bC7619fD4062A54d96268525cBC6FfEF",  # Blender.io
    "0x7F367cC41522cE07553e823bf3be79A889debe1B",  # Lazarus Group
    "0xd882cFc20F52f2599D84b8e8D58C7FB62cfE344b",  # Lazarus Group
    "0x7f19720a857f834887fc9a7bc0a0fbe7fc7f8102",  # Garantex (was a truncated 39-hex-digit copy)
]

# Patterns that signal a crypto wallet address in XML/CSV text
_ETH_ADDRESS_PREFIX = "0x"
_EVM_ADDRESS_RE = re.compile(r"0x[0-9a-f]{40}")

# Digital-currency program names OFAC uses
_CRYPTO_PROGRAM_KEYWORDS = frozenset(
    {
        "digital currency address",
        "digital currency",
        "virtual currency",
        "xbt",
        "eth",
        "usdt",
        "cryptocurrency",
    }
)


# ---------------------------------------------------------------------------
# Canonical address normalization (deterministic)
# ---------------------------------------------------------------------------


def normalize_address(addr: str) -> str:
    """
    Canonical normalization for EVM addresses.

    Rules (deterministic — two operators applying these get identical output):
    1. Strip whitespace
    2. Lowercase (checksums are display-only, not canonical)
    3. Ensure 0x prefix
    4. Require exactly 40 hex digits

    Malformed input raises ``ValueError``. It is never padded or truncated: a
    short or long token is a different (or no) address, and silently "fixing" it
    would screen the wrong wallet while leaving the intended one unscreened.

    ENS names are NEVER resolved — only raw hex addresses enter the tree.
    """
    addr = addr.strip().lower()
    if not addr.startswith("0x"):
        addr = "0x" + addr
    if not _EVM_ADDRESS_RE.fullmatch(addr):
        raise ValueError("Sanctions address must be 0x followed by exactly 40 hex digits")
    return addr


# ---------------------------------------------------------------------------
# Source content hashing (for reproducibility verification)
# ---------------------------------------------------------------------------


def sha256_bytes(data: bytes) -> str:
    """Return hex SHA-256 of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    """Return hex SHA-256 of a file."""
    with open(path, "rb") as f:
        return sha256_bytes(f.read())


# ---------------------------------------------------------------------------
# Fetchers
# ---------------------------------------------------------------------------


def _looks_like_eth_address(text: str) -> bool:
    text = text.strip()
    if not text.lower().startswith(_ETH_ADDRESS_PREFIX):
        return False
    # Exactly 40 hex digits. Near-miss tokens (38-42 digits) used to be accepted
    # and then padded/truncated into a different address.
    return _EVM_ADDRESS_RE.fullmatch(text.lower()) is not None


def _extract_eth_addresses_from_text(text: str) -> list[str]:
    results: list[str] = []
    for token in text.replace(",", " ").replace(";", " ").split():
        token = token.strip("\"'()[]{}<>")
        if _looks_like_eth_address(token):
            results.append(token)
    return results


def _xml_local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _direct_children(parent: ET.Element, local_tag: str) -> list[ET.Element]:
    return [child for child in list(parent) if _xml_local_tag(child.tag) == local_tag]


def _has_nonempty_child_text(parent: ET.Element, local_tag: str) -> bool:
    return any((child.text or "").strip() != "" for child in _direct_children(parent, local_tag))


def _validate_ofac_sdn_xml(root: ET.Element) -> None:
    """Validate OFAC SDN XML root, direct <sdnEntry> placement, and mandatory <uid>+<sdnType> fields."""
    if _xml_local_tag(root.tag) != "sdnlist":
        raise ValueError(f"Unexpected OFAC SDN XML root tag: {root.tag!r}")
    entries = _direct_children(root, "sdnentry")
    if not entries or not any(
        _has_nonempty_child_text(entry, "uid") and _has_nonempty_child_text(entry, "sdntype") for entry in entries
    ):
        raise ValueError("OFAC SDN XML contains no valid <sdnEntry> elements with <uid> and <sdnType>")


def _validate_ofac_consolidated_xml(root: ET.Element) -> None:
    """Validate OFAC Enhanced Consolidated XML <Sanctions>/<DistinctParties>/<DistinctParty FixedRef=...>/<Profile>."""
    if _xml_local_tag(root.tag) != "sanctions":
        raise ValueError(f"Unexpected OFAC consolidated XML root tag: {root.tag!r}")
    containers = _direct_children(root, "distinctparties")
    parties = [party for container in containers for party in _direct_children(container, "distinctparty")]
    if not parties or not any(
        bool(party.attrib.get("FixedRef", "").strip()) and bool(_direct_children(party, "profile")) for party in parties
    ):
        raise ValueError(
            "OFAC consolidated XML contains no valid <DistinctParties>/<DistinctParty FixedRef><Profile> entries"
        )


def _validate_eu_sanctions_xml(root: ET.Element) -> None:
    """Validate EU FSF XML <export>/<sanctionEntity logicalId|euReferenceNumber>/<nameAlias|subjectType>."""
    if _xml_local_tag(root.tag) != "export":
        raise ValueError(f"Unexpected EU sanctions XML root tag: {root.tag!r}")
    entities = _direct_children(root, "sanctionentity")
    if not entities or not any(
        (bool(entity.attrib.get("logicalId", "").strip()) or bool(entity.attrib.get("euReferenceNumber", "").strip()))
        and (bool(_direct_children(entity, "namealias")) or bool(_direct_children(entity, "subjecttype")))
        for entity in entities
    ):
        raise ValueError(
            "EU sanctions XML contains no valid <sanctionEntity> entries with identifier and subject/alias"
        )


async def fetch_ofac_sdn_xml(client: httpx.AsyncClient) -> tuple[list[str], dict[str, Any]]:
    addresses: list[str] = []
    meta: dict[str, Any] = {"source": OFAC_SDN_XML_URL, "fetched": False, "error": None}

    try:
        print(f"  Fetching OFAC SDN XML from {OFAC_SDN_XML_URL} ...")
        resp = await client.get(OFAC_SDN_XML_URL, timeout=HTTP_TIMEOUT)
        resp.raise_for_status()
        meta["status_code"] = resp.status_code
        meta["content_length"] = len(resp.content)
        meta["sha256"] = sha256_bytes(resp.content)
        meta["last_modified"] = resp.headers.get("Last-Modified", "unknown")

        root = ET.fromstring(resp.content)
        _validate_ofac_sdn_xml(root)
        ns = ""
        if root.tag.startswith("{"):
            ns = root.tag.split("}")[0] + "}"

        for elem in root.iter():
            tag_local = elem.tag.replace(ns, "") if ns else elem.tag
            if tag_local.lower() in ("feature", "id"):
                text_content = ET.tostring(elem, encoding="unicode", method="text")
                if text_content:
                    text_lower = text_content.lower()
                    is_crypto = any(kw in text_lower for kw in _CRYPTO_PROGRAM_KEYWORDS)
                    if is_crypto:
                        found = _extract_eth_addresses_from_text(text_content)
                        addresses.extend(found)
            if elem.text and _ETH_ADDRESS_PREFIX in (elem.text or ""):
                found = _extract_eth_addresses_from_text(elem.text)
                addresses.extend(found)

        raw_text = resp.text
        for token in raw_text.split():
            token = token.strip("\"'<>")
            if _looks_like_eth_address(token):
                addresses.append(token)

        meta["fetched"] = True
        meta["addresses_found"] = len(set(addresses))
        print(f"    Found {meta['addresses_found']} addresses in OFAC SDN XML")

    except Exception as exc:
        meta["error"] = str(exc)
        print(f"    OFAC SDN XML fetch failed: {exc}")

    return addresses, meta


async def fetch_ofac_consolidated_xml(client: httpx.AsyncClient) -> tuple[list[str], dict[str, Any]]:
    """Fetch the SLS consolidated list (CONS_ADVANCED.XML) and extract crypto addresses.

    Mirrors the SDN XML fetcher: parse features/ids that mention crypto program
    keywords, plus a raw-hex token sweep over the whole document. Addresses are
    raw hex only — no ENS or other name resolution.
    """
    addresses: list[str] = []
    meta: dict[str, Any] = {"source": OFAC_CONS_ADVANCED_XML_URL, "fetched": False, "error": None}

    try:
        print(f"  Fetching OFAC consolidated XML from {OFAC_CONS_ADVANCED_XML_URL} ...")
        resp = await client.get(OFAC_CONS_ADVANCED_XML_URL, timeout=HTTP_TIMEOUT)
        resp.raise_for_status()
        meta["status_code"] = resp.status_code
        meta["content_length"] = len(resp.content)
        meta["sha256"] = sha256_bytes(resp.content)
        meta["last_modified"] = resp.headers.get("Last-Modified", "unknown")

        root = ET.fromstring(resp.content)
        _validate_ofac_consolidated_xml(root)
        ns = ""
        if root.tag.startswith("{"):
            ns = root.tag.split("}")[0] + "}"

        for elem in root.iter():
            tag_local = elem.tag.replace(ns, "") if ns else elem.tag
            if tag_local.lower() in ("feature", "id"):
                text_content = ET.tostring(elem, encoding="unicode", method="text")
                if text_content:
                    text_lower = text_content.lower()
                    is_crypto = any(kw in text_lower for kw in _CRYPTO_PROGRAM_KEYWORDS)
                    if is_crypto:
                        found = _extract_eth_addresses_from_text(text_content)
                        addresses.extend(found)
            if elem.text and _ETH_ADDRESS_PREFIX in (elem.text or ""):
                found = _extract_eth_addresses_from_text(elem.text)
                addresses.extend(found)

        raw_text = resp.text
        for token in raw_text.split():
            token = token.strip("\"'<>")
            if _looks_like_eth_address(token):
                addresses.append(token)

        meta["fetched"] = True
        meta["addresses_found"] = len(set(addresses))
        print(f"    Found {meta['addresses_found']} addresses in OFAC consolidated XML")

    except Exception as exc:
        meta["error"] = str(exc)
        print(f"    OFAC consolidated XML fetch failed: {exc}")

    return addresses, meta


async def fetch_eu_sanctions_xml(client: httpx.AsyncClient) -> tuple[list[str], dict[str, Any]]:
    addresses: list[str] = []
    meta: dict[str, Any] = {"source": EU_SANCTIONS_URL, "fetched": False, "error": None}

    try:
        print(f"  Fetching EU sanctions XML from {EU_SANCTIONS_URL} ...")
        resp = await client.get(EU_SANCTIONS_URL, timeout=HTTP_TIMEOUT, follow_redirects=True)
        resp.raise_for_status()
        meta["status_code"] = resp.status_code
        meta["content_length"] = len(resp.content)
        meta["sha256"] = sha256_bytes(resp.content)
        meta["last_modified"] = resp.headers.get("Last-Modified", "unknown")

        root = ET.fromstring(resp.content)
        _validate_eu_sanctions_xml(root)
        for elem in root.iter():
            for text in (elem.text, elem.tail, *elem.attrib.values()):
                if text and _ETH_ADDRESS_PREFIX in text.lower():
                    addresses.extend(_extract_eth_addresses_from_text(text))

        meta["fetched"] = True
        meta["addresses_found"] = len(set(addresses))
        print(f"    Found {meta['addresses_found']} addresses in EU sanctions XML")

    except Exception as exc:
        meta["error"] = str(exc)
        print(f"    EU sanctions XML fetch failed: {exc}")

    return addresses, meta


# ---------------------------------------------------------------------------
# Address list artifact
# ---------------------------------------------------------------------------


def address_list_digest(addresses: list[str]) -> str:
    """SHA-256 over the canonical newline-joined address list (change detection)."""
    return sha256_bytes("\n".join(addresses).encode("ascii"))


def canonical_address_list(addresses: list[str]) -> list[str]:
    """Normalize, deduplicate and sort lexicographically."""
    return sorted({normalize_address(address) for address in addresses})


def atomic_write_json(path: str, payload: dict[str, Any]) -> None:
    """Write JSON atomically via a same-directory temporary file, fsync, and os.replace."""
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    os.makedirs(parent, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=parent,
            prefix=f".{os.path.basename(abs_path)}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            json.dump(payload, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, abs_path)
    except BaseException:
        if tmp_path is not None and os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def verify_list(path: str | None = None) -> bool:
    """Re-check that a written list is canonical and that its count and digest match."""
    path = path or OUTPUT_PATH
    try:
        with open(path) as handle:
            data = json.load(handle)
        addresses = data["sorted_addresses"]
        ok = (
            data.get("schema_version") == ARTIFACT_SCHEMA
            and type(addresses) is list
            and canonical_address_list(addresses) == addresses
            and data.get("address_count") == len(addresses)
            and data.get("address_list_digest") == address_list_digest(addresses)
        )
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"FAIL: {exc}")
        return False
    print(f"{'OK' if ok else 'FAIL'}: {path}")
    return ok


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


async def main(offline: bool = False, verify: bool = False) -> None:
    if verify:
        sys.exit(0 if verify_list() else 1)

    print("=" * 60)
    print("clearproof sanctions address list builder")
    print(f"Build script version: {BUILD_SCRIPT_VERSION}")
    print("=" * 60)

    script_path = os.path.abspath(__file__)
    script_hash = sha256_file(script_path)
    print(f"Script hash (SHA-256): {script_hash}")

    timestamp = datetime.now(timezone.utc).isoformat()
    all_addresses: list[str] = []
    source_meta: dict[str, Any] = {}
    counts: dict[str, int] = {}

    all_addresses.extend(KNOWN_OFAC_ADDRESSES)
    counts["hardcoded_ofac"] = len(KNOWN_OFAC_ADDRESSES)
    print(f"\n[1/4] Loaded {len(KNOWN_OFAC_ADDRESSES)} hardcoded OFAC addresses")

    if not offline:
        async with httpx.AsyncClient(
            headers={"User-Agent": "clearproof-sanctions-fetcher/1.0"},
            follow_redirects=True,
        ) as client:
            print("\n[2/4] Fetching OFAC SDN XML ...")
            sdn_addrs, sdn_meta = await fetch_ofac_sdn_xml(client)
            all_addresses.extend(sdn_addrs)
            source_meta["ofac_sdn_xml"] = sdn_meta
            counts["ofac_sdn_xml"] = len(set(sdn_addrs))

            print("\n[3/4] Fetching OFAC consolidated XML ...")
            xml_addrs, cons_meta = await fetch_ofac_consolidated_xml(client)
            all_addresses.extend(xml_addrs)
            source_meta["ofac_consolidated_xml"] = cons_meta
            counts["ofac_consolidated_xml"] = len(set(xml_addrs))

            print("\n[4/4] Fetching EU sanctions XML ...")
            eu_addrs, eu_meta = await fetch_eu_sanctions_xml(client)
            all_addresses.extend(eu_addrs)
            source_meta["eu_sanctions_xml"] = eu_meta
            counts["eu_sanctions_xml"] = len(set(eu_addrs))

        failed = sorted(name for name, meta in source_meta.items() if meta.get("error") or not meta.get("fetched"))
        if failed:
            print(
                f"FAIL: sanctions feed(s) did not fetch cleanly: {', '.join(failed)}; nothing written",
                file=sys.stderr,
            )
            sys.exit(1)
    else:
        print("\n[2-4/4] Skipped HTTP fetches (--offline mode)")
        source_meta["mode"] = "offline"

    addresses = canonical_address_list(all_addresses)
    print(f"\nTotal unique normalized addresses: {len(addresses)}")

    output = {
        "schema_version": ARTIFACT_SCHEMA,
        "sorted_addresses": addresses,
        "address_count": len(addresses),
        "address_list_digest": address_list_digest(addresses),
        "source_manifest": {
            "build_script_version": BUILD_SCRIPT_VERSION,
            "build_script_hash": script_hash,
            "normalization_spec": {
                "method": "lowercase_hex_0x_prefix_40chars",
                "ens_resolution": "never",
                "sort_order": "lexicographic_on_normalized_hex",
                "dedup": "case_insensitive_after_normalization",
            },
            "fetch_timestamp": timestamp,
            "sources": source_meta,
            "address_counts_per_source": counts,
            "total_unique_addresses": len(addresses),
        },
    }

    atomic_write_json(OUTPUT_PATH, output)
    print(f"\nWrote sanctions address list to {OUTPUT_PATH}")
    print(f"  Addresses: {len(addresses)}")
    print(f"  Digest:    {output['address_list_digest']}")
    print(f"  Script:    v{BUILD_SCRIPT_VERSION} ({script_hash[:16]}...)")
    print("Done.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build the normalized sanctions address list (deterministic)")
    parser.add_argument("--offline", action="store_true", help="Skip HTTP fetches; use only hardcoded addresses")
    parser.add_argument("--verify", action="store_true", help="Re-check the written list is canonical")
    args = parser.parse_args()
    asyncio.run(main(offline=args.offline, verify=args.verify))
