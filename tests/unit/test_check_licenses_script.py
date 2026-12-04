"""Unit tests for `scripts/check_licenses.py` (100% branch coverage)."""

from __future__ import annotations

import json
from email.message import Message
from types import SimpleNamespace

from scripts import check_licenses as mod


def _fake_dist(name: str, *, expr: str = "", lic: str = "", classifiers: list[str] | None = None):
    msg = Message()
    if name:
        msg["Name"] = name
    if expr:
        msg["License-Expression"] = expr
    if lic:
        msg["License"] = lic
    for c in classifiers or []:
        msg["Classifier"] = c
    return SimpleNamespace(metadata=msg)


def test_helpers_and_dual_license_handling():
    assert mod._package_name_from_lock_key("") == "root"
    assert mod._package_name_from_lock_key("node_modules/snarkjs/node_modules/ffjavascript") == "ffjavascript"
    assert mod._package_name_from_lock_key("apps/docs") == "apps/docs"

    assert mod._is_forbidden_license("") is True
    assert mod._is_forbidden_license("Apache-2.0") is False
    assert mod._is_forbidden_license("Apache-2.0 OR GPL-2.0") is False
    assert mod._is_forbidden_license("GPL-3.0") is True
    assert mod._is_forbidden_license("AGPL-3.0-only") is True
    assert mod._is_forbidden_license("UNKNOWN") is True


def test_workspace_manifests_and_package_lock_checks(tmp_path):
    # Missing root manifest and missing lockfile
    assert mod.check_workspace_manifests(tmp_path) == []
    assert len(mod.check_package_lock(tmp_path / "package-lock.json")) == 1

    # Valid root + missing/forbidden workspace license
    (tmp_path / "package.json").write_text(json.dumps({"name": "root", "license": "Apache-2.0"}), encoding="utf-8")
    (tmp_path / "apps" / "web").mkdir(parents=True)
    (tmp_path / "apps" / "web" / "package.json").write_text(json.dumps({"name": "web"}), encoding="utf-8")
    (tmp_path / "packages" / "bad").mkdir(parents=True)
    (tmp_path / "packages" / "bad" / "package.json").write_text(
        json.dumps({"name": "bad", "license": "AGPL-3.0"}), encoding="utf-8"
    )
    manifest_errs = mod.check_workspace_manifests(tmp_path)
    assert len(manifest_errs) == 2
    assert any("apps/web/package.json" in e for e in manifest_errs)
    assert any("packages/bad/package.json" in e for e in manifest_errs)

    # Legacy manifest fallback resolution (MIT via `licenses` array, direct `license`, empty, missing)
    legacy_dir = tmp_path / "node_modules" / "legacy-mit"
    legacy_dir.mkdir(parents=True)
    (legacy_dir / "package.json").write_text(json.dumps({"licenses": [{"type": "MIT"}]}), encoding="utf-8")
    direct_dir = tmp_path / "node_modules" / "direct-bsd"
    direct_dir.mkdir(parents=True)
    (direct_dir / "package.json").write_text(json.dumps({"license": "BSD-3-Clause"}), encoding="utf-8")
    empty_dir = tmp_path / "node_modules" / "empty-lic"
    empty_dir.mkdir(parents=True)
    (empty_dir / "package.json").write_text(json.dumps({"licenses": []}), encoding="utf-8")
    no_lic_dir = tmp_path / "node_modules" / "no-lic"
    no_lic_dir.mkdir(parents=True)
    (no_lic_dir / "package.json").write_text(json.dumps({"name": "no-lic"}), encoding="utf-8")

    # Lockfile: skips root/link/reviewed/sharp, resolves legacy licenses, catches new GPL/missing/weird
    lock = {
        "packages": {
            "": {"license": "Apache-2.0"},
            "node_modules/@clearproof/docs": {"link": True},
            "node_modules/snarkjs": {"license": "GPL-3.0"},
            "node_modules/@img/sharp-libvips-linux-x64": {"license": "LGPL-3.0-or-later"},
            "node_modules/good-pkg": {"license": "MIT"},
            "node_modules/legacy-mit": {},
            "node_modules/direct-bsd": {},
            "node_modules/empty-lic": {},
            "node_modules/no-lic": {},
            "node_modules/missing-disk": {},
            "node_modules/bad-gpl": {"license": "GPL-3.0"},
            "node_modules/weird-lic": {"license": {"type": "UNKNOWN"}},
        }
    }
    lock_path = tmp_path / "package-lock.json"
    lock_path.write_text(json.dumps(lock), encoding="utf-8")
    lock_errs = mod.check_package_lock(lock_path)
    assert len(lock_errs) == 5
    assert any("empty-lic" in e for e in lock_errs)
    assert any("no-lic" in e for e in lock_errs)
    assert any("missing-disk" in e for e in lock_errs)
    assert any("bad-gpl" in e for e in lock_errs)
    assert any("weird-lic" in e for e in lock_errs)


def test_python_distributions_check():
    dists = [
        _fake_dist(""),
        _fake_dist("psycopg", expr="LGPL-3.0-only"),
        _fake_dist("fastapi", expr="MIT"),
        _fake_dist("dual-pkg", expr="MIT OR GPL-3.0"),
        _fake_dist("no-meta"),
        _fake_dist("pymupdf", classifiers=["License :: OSI Approved :: GNU Affero General Public License v3"]),
        _fake_dist("evil-gpl", lic="GPL-3.0"),
    ]
    errs = mod.check_python_distributions(dists)
    assert len(errs) == 2
    assert any("pymupdf" in e for e in errs)
    assert any("evil-gpl" in e for e in errs)


def test_main_passes_on_real_repo_and_fails_on_violation(tmp_path, capsys):
    assert mod.main([]) == 0
    assert "OK: License audit passed" in capsys.readouterr().out

    (tmp_path / "package.json").write_text(json.dumps({"name": "bad-root"}), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {}}), encoding="utf-8")
    assert mod.main(["--root", str(tmp_path)]) == 1
    assert "LICENSE-FAIL:" in capsys.readouterr().err
