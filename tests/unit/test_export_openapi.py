"""Unit tests for deterministic OpenAPI export & CI drift check."""

from __future__ import annotations

import json
import runpy
import sys

from scripts import export_openapi


def test_export_openapi_write_check_and_drift(tmp_path):
    out = tmp_path / "openapi.json"
    assert export_openapi.main(["--output", str(out)]) == 0
    parsed = json.loads(out.read_text(encoding="utf-8"))
    assert "/pilot/policy/activate" in parsed["paths"]
    assert "/pilot/roots/quorum-status" in parsed["paths"]
    assert "/pilot/evidence/export" in parsed["paths"]
    assert "/pilot/proof/jobs" in parsed["paths"]
    # The retired legacy 16-signal routes are never part of the published contract.
    assert not any(path.startswith(("/proof/", "/credential/", "/metrics")) for path in parsed["paths"])

    # Check mode succeeds on identical file
    assert export_openapi.main(["--output", str(out), "--check"]) == 0

    # Check mode fails on drift or missing file
    out.write_text("{}", encoding="utf-8")
    assert export_openapi.main(["--output", str(out), "--check"]) == 1
    assert export_openapi.main(["--output", str(tmp_path / "missing.json"), "--check"]) == 1


def test_committed_openapi_snapshot_is_in_sync():
    assert export_openapi.main(["--check"]) == 0


def test_export_openapi_script_entrypoint(tmp_path, monkeypatch):
    out = tmp_path / "cli-openapi.json"
    monkeypatch.setattr(sys, "argv", ["export_openapi.py", "--output", str(out)])
    try:
        runpy.run_path(str(export_openapi.__file__), run_name="__main__")
    except SystemExit as exc:
        assert exc.code == 0
    assert out.is_file()
