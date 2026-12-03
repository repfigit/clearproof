#!/usr/bin/env python3
"""Export or CI-check the deterministic OpenAPI 3.1 schema for the Clearproof FastAPI app."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = ROOT / "specs" / "openapi-pilot-v1.json"

sys.path.insert(0, str(ROOT))

from src.api.main import create_app  # noqa: E402


def render_openapi() -> str:
    """Render deterministic, sorted OpenAPI JSON for the current Clearproof FastAPI routes."""
    prev_legacy = os.environ.get("ENABLE_LEGACY_API")
    os.environ["ENABLE_LEGACY_API"] = "0"
    try:
        schema = create_app().openapi()
    finally:
        if prev_legacy is None:
            os.environ.pop("ENABLE_LEGACY_API", None)
        else:
            os.environ["ENABLE_LEGACY_API"] = prev_legacy
    return json.dumps(schema, indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export or verify the deterministic OpenAPI schema snapshot")
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT), help="Path to OpenAPI JSON snapshot")
    parser.add_argument("--check", action="store_true", help="Exit nonzero if the committed snapshot differs")
    args = parser.parse_args(argv)

    target = Path(args.output)
    rendered = render_openapi()
    if args.check:
        if not target.is_file() or target.read_text(encoding="utf-8") != rendered:
            print(
                f"FAIL: OpenAPI snapshot out of date at {target}. Run `uv run python scripts/export_openapi.py`.",
                file=sys.stderr,
            )
            return 1
        print(f"OK: OpenAPI snapshot matches {target}")
        return 0

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(rendered, encoding="utf-8")
    print(f"Wrote OpenAPI snapshot to {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
