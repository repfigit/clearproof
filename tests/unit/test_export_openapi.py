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


def test_private_json_contracts_and_references():
    app = export_openapi.create_app()
    schema = app.openapi()
    assert app.openapi() is schema
    posts = {path: item["post"] for path, item in schema["paths"].items() if "post" in item}
    assert {path for path, op in posts.items() if "requestBody" not in op} == {
        "/auth/logout",
        "/pilot/admin/api-keys/{key_id}/revoke",
        "/pilot/audit/verify",
        "/pilot/proof/jobs/{job_id}/cancel",
        "/pilot/proof/jobs/{job_id}/retry",
    }
    for path in ("/pilot/admin/api-keys/{key_id}/rotate", "/pilot/audit/export"):
        assert posts[path]["requestBody"]["required"] is False

    def check_refs(node):
        if isinstance(node, dict):
            if "$ref" in node:
                assert node["$ref"].startswith("#/components/schemas/")
                assert node["$ref"].split("/")[-1] in schema["components"]["schemas"]
            for child in node.values():
                check_refs(child)
        elif isinstance(node, list):
            for child in node:
                check_refs(child)

    check_refs(schema)
    authorize = posts["/pilot/proof/authorize"]
    body = authorize["requestBody"]
    assert body["required"] and body["x-max-body-bytes"] == 16384
    ref = body["content"]["application/json"]["schema"]["$ref"]
    model = schema["components"]["schemas"][ref.split("/")[-1]]
    assert {"idempotency_key", "proof_json", "public_signals", "fact_ids"} <= set(model["required"])
    signals = model["properties"]["public_signals"]
    assert signals["minItems"] == signals["maxItems"] == 8
    assert {"408", "413", "422"} <= authorize["responses"].keys()
    for provider, header in (("custody", "x-clearproof-signature"), ("fireblocks", "fireblocks-webhook-signature")):
        params = posts[f"/pilot/{provider}/{{integration_id}}"]["parameters"]
        assert any(p["in"] == "header" and p["name"] == header and p["required"] for p in params)
