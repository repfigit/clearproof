"""Packaging verification for the installed ``src`` namespace and Poseidon data files (W3-#3)."""

from __future__ import annotations

import importlib.metadata
import os
import subprocess
import sys
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_pyproject_pins_src_namespace_and_poseidon_package_data():
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    setuptools_cfg = pyproject["tool"]["setuptools"]
    find_cfg = setuptools_cfg["packages"]["find"]
    assert find_cfg["where"] == ["."]
    assert find_cfg["include"] == ["src", "src.*"]

    data_cfg = setuptools_cfg["package-data"]
    assert "poseidon_constants.json" in data_cfg["src.registry"]
    assert "poseidon_constants_bls12381.json" in data_cfg["src.registry"]

    dist = importlib.metadata.distribution("clearproof")
    top_level = (dist.read_text("top_level.txt") or "").splitlines()
    assert top_level == ["src"], f"Expected top_level=['src'], got {top_level!r}"


def test_installed_src_entrypoints_import_outside_repo_checkout(tmp_path):
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    script = (
        "import src, src.api.main, src.prover.proof_job_worker, src.registry.poseidon as p; "
        "assert p.poseidon_hash([1, 2]) > 0; "
        "print('OK')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    assert "OK" in proc.stdout
