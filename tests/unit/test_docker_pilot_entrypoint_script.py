"""The container entry point reuses verified inputs and never runs acceptance on unverified ones."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "docker/pilot/run-pilot.sh"
STUB_PYTHON = """#!/bin/bash
if [ "$1" = "-c" ]; then
  echo "pilot-transfer-v3 ${POLICY_SCHEMA_DIGEST:-stub-policy-v1} s0,s1,s2,s3,s4,s5,s6,s7"
  exit 0
fi
echo "$@" >> "$CALLS"
case "$1" in
  scripts/test_development_circuits.py) mkdir -p "$2/pilot" || exit 9; exit "${BUILD_EXIT:-0}" ;;
  scripts/test_pilot_local.py) exit "${PILOT_EXIT:-0}" ;;
esac
exit 8
"""


@pytest.fixture
def harness(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("The entry point refuses to run as root")
    commands = tmp_path / "bin"
    commands.mkdir()
    for name in ["id", "date", "mv", "mkdir", "touch", "rm", "echo", "bash", "find", "sort", "xargs"]:
        (commands / name).symlink_to(shutil.which(name))
    real_sha256sum = shutil.which("sha256sum")
    data = tmp_path / "data"
    data.mkdir()
    (tmp_path / "circuits").mkdir()
    (tmp_path / "circuits/pilot_compliance.circom").write_text("pragma circom 2.2.2;\n")
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/test_development_circuits.py").write_text("# stub builder\n")
    (tmp_path / "scripts/generate_verifier.mjs").write_text("// stub verifier generator\n")
    (tmp_path / "node_modules/circomlib/circuits").mkdir(parents=True)
    (tmp_path / "node_modules/circomlib/circuits/poseidon.circom").write_text("pragma circom 2.0.0;\n")
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}\n')
    (tmp_path / "uv.lock").write_text("version = 1\n")
    calls = tmp_path / "calls.log"
    calls.touch()
    python = tmp_path / "python"
    python.write_text(STUB_PYTHON)
    python.chmod(0o755)

    def stub(name, body):
        path = commands / name
        path.write_text("#!/bin/bash\n" + body)
        path.chmod(0o755)

    # Consume the checksum line before exiting. An early exit can give the
    # upstream echo SIGPIPE and make pipefail reject a successful stub check.
    stub(
        "sha256sum",
        'if [ "${1:-}" = "--check" ]; then read -r digest path || exit 2; exit "${SHA_EXIT:-0}"; fi\n'
        f'exec "{real_sha256sum}" "$@"\n',
    )
    stub("circom", 'echo "circom compiler ${CIRCOM_VER:-2.2.2}"\n')
    stub("node", 'echo "${NODE_VER:-v26.0.0}"\n')
    stub("curl", 'echo curl >> "$CALLS"\nwhile [ "$1" != "-o" ]; do shift; done\necho ptau > "$2"\n')

    def run(**env):
        result = subprocess.run(
            ["/bin/bash", str(SCRIPT)],
            cwd=tmp_path,
            env={
                "PATH": str(commands),
                "PILOT_DATA": str(data),
                "PILOT_PYTHON": str(python),
                "POSTGRES_BIN": "/synthetic/postgres/bin",
                "CALLS": str(calls),
                **env,
            },
            capture_output=True,
            text=True,
            timeout=30,
        )
        return result, calls.read_text().splitlines()

    return data, run


def test_first_run_downloads_builds_then_runs_preflight_and_acceptance(harness):
    data, run = harness
    result, calls = run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "UNAPPROVED" in result.stdout
    artifacts = data / "development-artifacts"
    assert calls[0] == "curl"
    assert calls[1] == f"scripts/test_development_circuits.py {artifacts} --prepared-ptau {data}/ppot_0080_17.ptau"
    (run_dir,) = (data / "runs").parent.glob("runs")
    preflight, acceptance = calls[2], calls[3]
    assert preflight.endswith("--postgres-bin /synthetic/postgres/bin --preflight")
    assert acceptance + " --preflight" == preflight
    assert acceptance.startswith(f"scripts/test_pilot_local.py {artifacts}/pilot {run_dir}/")
    fp = (artifacts / ".complete").read_text().strip()
    assert len(fp) == 64 and len(calls) == 4


def test_second_run_reuses_verified_inputs_and_uses_a_new_run_directory(harness):
    data, run = harness
    first_result, first_calls = run()
    assert first_result.returncode == 0, first_result.stdout + first_result.stderr
    assert len(first_calls) == 4
    result, calls = run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Reusing development artifacts" in result.stdout
    second_calls = calls[4:]
    assert [call.split()[0] for call in second_calls] == ["scripts/test_pilot_local.py"] * 2


def test_legacy_empty_complete_or_changed_inputs_invalidates_cached_artifacts(harness, tmp_path):
    data, run = harness
    # 1. Legacy empty .complete marker from older image must NOT be trusted.
    (data / "ppot_0080_17.ptau").write_text("ptau")
    (data / "development-artifacts/pilot").mkdir(parents=True)
    (data / "development-artifacts/.complete").touch()
    result, calls = run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "rotating stale development artifacts" in result.stdout
    assert list(data.glob("development-artifacts.stale.*"))
    assert calls[0].startswith("scripts/test_development_circuits.py")
    fp_initial = (data / "development-artifacts/.complete").read_text().strip()
    assert len(fp_initial) == 64

    # 2. Editing circuit source invalidates the cached fingerprint and rebuilds.
    (tmp_path / "circuits/pilot_compliance.circom").write_text("pragma circom 2.2.2; // edited\n")
    result2, calls2 = run()
    assert result2.returncode == 0, result2.stdout + result2.stderr
    assert "rotating stale development artifacts" in result2.stdout
    assert calls2[len(calls)].startswith("scripts/test_development_circuits.py")
    fp_circuit = (data / "development-artifacts/.complete").read_text().strip()
    assert fp_circuit != fp_initial

    # 3. Changing compiler version invalidates the cached fingerprint and rebuilds.
    result3, calls3 = run(CIRCOM_VER="2.2.3")
    assert result3.returncode == 0, result3.stdout + result3.stderr
    assert "rotating stale development artifacts" in result3.stdout
    assert calls3[len(calls2)].startswith("scripts/test_development_circuits.py")
    fp_compiler = (data / "development-artifacts/.complete").read_text().strip()
    assert fp_compiler != fp_circuit

    # 4. Changing lockfile invalidates the cached fingerprint and rebuilds.
    (tmp_path / "uv.lock").write_text("version = 2\n")
    result4, calls4 = run(CIRCOM_VER="2.2.3")
    assert result4.returncode == 0, result4.stdout + result4.stderr
    assert "rotating stale development artifacts" in result4.stdout
    assert calls4[len(calls3)].startswith("scripts/test_development_circuits.py")

    # 5. Changing scripts/generate_verifier.mjs invalidates the cached fingerprint and rebuilds.
    (tmp_path / "scripts/generate_verifier.mjs").write_text("// updated verifier generator\n")
    result5, calls5 = run(CIRCOM_VER="2.2.3")
    assert result5.returncode == 0, result5.stdout + result5.stderr
    assert "rotating stale development artifacts" in result5.stdout
    assert calls5[len(calls4)].startswith("scripts/test_development_circuits.py")

    # 6. Changing resolved node_modules/circomlib/circuits source invalidates the cached fingerprint.
    (tmp_path / "node_modules/circomlib/circuits/poseidon.circom").write_text("pragma circom 2.0.0; // changed\n")
    result6, calls6 = run(CIRCOM_VER="2.2.3")
    assert result6.returncode == 0, result6.stdout + result6.stderr
    assert "rotating stale development artifacts" in result6.stdout
    assert calls6[len(calls5)].startswith("scripts/test_development_circuits.py")

    # 7. Changing POLICY_SCHEMA_DIGEST / proof profile invalidates the cached fingerprint.
    result7, calls7 = run(CIRCOM_VER="2.2.3", POLICY_SCHEMA_DIGEST="stub-policy-v2")
    assert result7.returncode == 0, result7.stdout + result7.stderr
    assert "rotating stale development artifacts" in result7.stdout
    assert calls7[len(calls6)].startswith("scripts/test_development_circuits.py")


def test_interrupted_build_is_set_aside_not_reused(harness):
    data, run = harness
    (data / "ppot_0080_17.ptau").write_text("ptau")
    stale = data / "development-artifacts"
    stale.mkdir()
    (stale / "partial.zkey").write_text("partial")
    result, calls = run()
    assert result.returncode == 0, result.stdout + result.stderr
    (moved,) = data.glob("development-artifacts.incomplete.*")
    assert (moved / "partial.zkey").is_file() and not (stale / "partial.zkey").exists()
    assert calls[0].startswith("scripts/test_development_circuits.py")


def test_digest_mismatch_after_download_stops_before_any_build(harness):
    data, run = harness
    result, calls = run(SHA_EXIT="1")
    assert result.returncode == 1
    assert "does not match its pinned SHA-256" in result.stderr
    assert calls == ["curl"] and not (data / "development-artifacts").exists()


def test_failed_build_is_not_marked_complete_and_acceptance_does_not_run(harness):
    data, run = harness
    result, calls = run(BUILD_EXIT="3")
    assert result.returncode == 3
    assert not (data / "development-artifacts/.complete").exists()
    assert not any(call.startswith("scripts/test_pilot_local.py") for call in calls)


def test_failed_preflight_stops_before_the_acceptance_run(harness):
    data, run = harness
    result, calls = run(PILOT_EXIT="4")
    assert result.returncode == 4
    assert [call for call in calls if call.startswith("scripts/test_pilot_local.py")] == [calls[-1]]
    assert calls[-1].endswith("--preflight") and "Done." not in result.stdout


def test_unwritable_data_directory_is_refused(harness, tmp_path):
    _, run = harness
    result, calls = run(PILOT_DATA=str(tmp_path / "missing"))
    assert result.returncode == 2 and "must be a writable directory" in result.stderr and calls == []
