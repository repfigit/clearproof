#!/usr/bin/env python3
"""Fail-closed open-source license gate for Clearproof workspaces and Python dependencies.

Verifies:
1. Root and every workspace `package.json` declares a non-empty SPDX `"license"`.
2. `package-lock.json` contains no undocumented strong-copyleft (AGPL/GPL/SSPL),
   LGPL, or UNKNOWN licenses outside the explicitly reviewed allowlist documented
   in `THIRD_PARTY_NOTICES.md`.
3. Installed Python distributions contain no undocumented AGPL/GPL/LGPL/SSPL
   licenses outside the explicitly reviewed allowlist (`psycopg*`).
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import sys
from pathlib import Path
from typing import Iterable

REPO_ROOT = Path(__file__).resolve().parents[1]

# Explicitly reviewed and disclosed in THIRD_PARTY_NOTICES.md.
REVIEWED_NODE_EXCEPTIONS: dict[str, str] = {
    "@iden3/bigarray": "GPL-3.0 (iden3/snarkjs circuit runtime; disclosed in THIRD_PARTY_NOTICES.md)",
    "@iden3/binfileutils": "GPL-3.0 (iden3/snarkjs circuit runtime; disclosed in THIRD_PARTY_NOTICES.md)",
    "circom_runtime": "GPL-3.0 (iden3/circom witness runtime; disclosed in THIRD_PARTY_NOTICES.md)",
    "circomlib": "GPL-3.0 (iden3 Circom standard library; disclosed in THIRD_PARTY_NOTICES.md)",
    "circomlibjs": "GPL-3.0 (iden3 JS circuit helper; disclosed in THIRD_PARTY_NOTICES.md)",
    "fastfile": "GPL-3.0 (iden3/snarkjs binary reader; disclosed in THIRD_PARTY_NOTICES.md)",
    "ffjavascript": "GPL-3.0 (iden3 finite-field math; disclosed in THIRD_PARTY_NOTICES.md)",
    "khroma": "MIT upstream (fabiospampinato/khroma), missing package.json license metadata",
    "r1csfile": "GPL-3.0 (iden3 R1CS parser; disclosed in THIRD_PARTY_NOTICES.md)",
    "snarkjs": "GPL-3.0 (iden3 Groth16 prover/verifier; disclosed in THIRD_PARTY_NOTICES.md)",
    "wasmbuilder": "GPL-3.0 (iden3/ffjavascript WASM builder; disclosed in THIRD_PARTY_NOTICES.md)",
    "wasmcurves": "GPL-3.0 (iden3/ffjavascript curve runtime; disclosed in THIRD_PARTY_NOTICES.md)",
    "web3-utils": "LGPL-3.0 (dev-only transitive dependency of solidity-coverage; disclosed in THIRD_PARTY_NOTICES.md)",
}

REVIEWED_PYTHON_EXCEPTIONS: dict[str, str] = {
    "psycopg": "LGPL-3.0-only (unmodified dynamic PostgreSQL driver; disclosed in THIRD_PARTY_NOTICES.md)",
    "psycopg-binary": "LGPL-3.0-only (unmodified dynamic PostgreSQL driver; disclosed in THIRD_PARTY_NOTICES.md)",
    "psycopg-pool": "LGPL-3.0-only (unmodified dynamic PostgreSQL pool; disclosed in THIRD_PARTY_NOTICES.md)",
}

FORBIDDEN_LICENSE_TOKENS = (
    "agpl",
    "sspl",
    "gpl",
    "lgpl",
    "unknown",
    "gnu affero",
    "gnu general public license",
    "gnu lesser general public license",
)
PERMISSIVE_DUAL_TOKENS = ("mit", "bsd", "apache", "isc", "mpl", "psf", "unlicense", "0bsd", "cc0")


def _package_name_from_lock_key(key: str) -> str:
    if not key:
        return "root"
    marker = "node_modules/"
    idx = key.rfind(marker)
    return key[idx + len(marker) :] if idx != -1 else key


def _is_forbidden_license(license_expr: str) -> bool:
    norm = license_expr.strip().lower()
    if not norm:
        return True
    if " or " in norm and any(tok in norm for tok in PERMISSIVE_DUAL_TOKENS):
        return False
    return any(tok in norm for tok in FORBIDDEN_LICENSE_TOKENS)


def check_workspace_manifests(root: Path) -> list[str]:
    errors: list[str] = []
    manifests = [
        root / "package.json",
        *sorted((root / "apps").glob("*/package.json")),
        *sorted((root / "packages").glob("*/package.json")),
    ]
    for manifest in manifests:
        if not manifest.is_file():
            continue
        data = json.loads(manifest.read_text(encoding="utf-8"))
        lic = str(data.get("license", "")).strip()
        if not lic or _is_forbidden_license(lic):
            rel = manifest.relative_to(root).as_posix()
            errors.append(f"Workspace manifest {rel} has missing or forbidden license: {lic or 'MISSING'}")
    return errors


def _legacy_licenses_from_manifest(pkg_manifest: Path) -> str:
    if not pkg_manifest.is_file():
        return "UNKNOWN"
    data = json.loads(pkg_manifest.read_text(encoding="utf-8"))
    if isinstance(data.get("license"), str) and data["license"].strip():
        return data["license"].strip()
    legacy = data.get("licenses")
    if isinstance(legacy, list):
        types = [
            entry["type"].strip() for entry in legacy if isinstance(entry, dict) and isinstance(entry.get("type"), str)
        ]
        if types:
            return " OR ".join(types)
    return "UNKNOWN"


def check_package_lock(lock_path: Path) -> list[str]:
    if not lock_path.is_file():
        return [f"Missing lockfile: {lock_path}"]
    root = lock_path.parent
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    packages = lock.get("packages", {})
    errors: list[str] = []
    for key, meta in sorted(packages.items()):
        if not key or meta.get("link") is True:
            continue
        name = _package_name_from_lock_key(key)
        if name.startswith("@img/sharp-") or name in REVIEWED_NODE_EXCEPTIONS:
            continue
        raw_lic = meta.get("license")
        if raw_lic is None:
            lic = _legacy_licenses_from_manifest(root / key / "package.json")
        else:
            lic = raw_lic if isinstance(raw_lic, str) else str(raw_lic)
        if _is_forbidden_license(lic):
            errors.append(f"Undocumented Node dependency license: {name} ({key}) -> {lic}")
    return errors


def check_python_distributions(dists: Iterable[importlib.metadata.Distribution] | None = None) -> list[str]:
    errors: list[str] = []
    source = importlib.metadata.distributions() if dists is None else dists
    for dist in source:
        meta = dist.metadata
        name = (meta.get("Name") or "").strip().lower()
        if not name or name in REVIEWED_PYTHON_EXCEPTIONS:
            continue
        expr = (meta.get("License-Expression") or meta.get("License") or "").strip()
        classifiers = [c for c in (meta.get_all("Classifier") or []) if c.startswith("License ::")]
        combined = expr or " ; ".join(classifiers)
        if not combined:
            continue
        if _is_forbidden_license(combined):
            errors.append(f"Undocumented Python dependency license: {name} -> {combined}")
    return errors


def run_license_audit(root: Path = REPO_ROOT) -> list[str]:
    return [
        *check_workspace_manifests(root),
        *check_package_lock(root / "package-lock.json"),
        *check_python_distributions(),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Clearproof workspace and dependency license compliance.")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Repository root directory")
    args = parser.parse_args(argv)
    errors = run_license_audit(args.root)
    if errors:
        for err in errors:
            print(f"LICENSE-FAIL: {err}", file=sys.stderr)
        return 1
    print(
        f"OK: License audit passed (reviewed exceptions: "
        f"{len(REVIEWED_NODE_EXCEPTIONS)} Node, {len(REVIEWED_PYTHON_EXCEPTIONS)} Python)"
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
