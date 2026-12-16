"""Fingerprint the tracked source checkout and validate frozen circuit sources for audit handoff."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.prover.preaudit_profile import validate_preaudit_profile  # noqa: E402

SCOPE = (
    "circuits",
    "src",
    "specs",
    "protos",
    "scripts",
    "tests",
    "packages/contracts",
    "packages/proof",
    "packages/cli",
    "package.json",
    "package-lock.json",
    "pyproject.toml",
    "uv.lock",
    ".github/workflows/ci.yml",
)


def manifest(root: Path) -> dict:
    def git(*args: str) -> bytes:
        return subprocess.check_output(["git", *args], cwd=root)

    profile = validate_preaudit_profile(root)
    revision = git("rev-parse", "HEAD").decode().strip()
    paths = git("ls-files", "-z", "--", *SCOPE).decode().split("\0")
    files = {}
    for name in sorted(filter(None, paths)):
        path = root / name
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            raise ValueError("Review scope requires regular files inside the checkout")
        files[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return {
        "schema_version": "clearproof-audit-scope-v1",
        "base_commit": revision,
        "scope_dirty": bool(git("status", "--porcelain", "--untracked-files=normal", "--", *SCOPE)),
        "scope": list(SCOPE),
        "tracked_file_sha256": files,
        "profile_id": profile.profile_id,
        "manifest_digest": profile.digest,
        "assurance": profile.assurance,
        "production_eligible": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", type=Path, help="Compare with a previously exported clean scope")
    args = parser.parse_args(argv)
    data = manifest(ROOT)
    rendered = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if args.check:
        if data["scope_dirty"] or args.check.read_bytes() != rendered.encode():
            print("Audit scope differs or checkout contains pending changes", file=sys.stderr)
            return 1
        return 0
    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
