import hashlib
import json
import subprocess
from types import SimpleNamespace

import pytest

from scripts import export_audit_scope as scope


def test_audit_scope_repeatability_and_drift(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(scope, "ROOT", tmp_path)
    profile = SimpleNamespace(profile_id="synthetic", digest="a" * 64, assurance="development-unapproved")
    monkeypatch.setattr(scope, "validate_preaudit_profile", lambda root: profile)

    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q")
    source = tmp_path / "src" / "example.py"
    source.parent.mkdir()
    source.write_bytes(b"pass\n")
    git("add", "src")
    git("-c", "user.email=test@example.invalid", "-c", "user.name=Test", "commit", "-qm", "test")
    assert scope.main([]) == 0
    saved = tmp_path / "scope.json"
    saved.write_text(capsys.readouterr().out)
    data = json.loads(saved.read_bytes())
    assert data["tracked_file_sha256"] == {"src/example.py": hashlib.sha256(source.read_bytes()).hexdigest()}
    assert data["production_eligible"] is False
    assert scope.main(["--check", str(saved)]) == 0
    saved.write_text("{}")
    assert scope.main(["--check", str(saved)]) == 1
    source.write_bytes(b"changed\n")
    assert scope.manifest(tmp_path)["scope_dirty"]
    source.unlink()
    source.symlink_to(saved)
    with pytest.raises(ValueError, match="regular files"):
        scope.manifest(tmp_path)
