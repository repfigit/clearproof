#!/usr/bin/env bash
# Entry point of the local pilot acceptance image. DEVELOPMENT ONLY.
#
# Runs the same three steps as "Start from a source checkout" in the README:
#   1. fetch and SHA-256-check the pinned powers-of-tau file,
#   2. build the pilot-transfer-v3 circuit and fresh UNAPPROVED development keys,
#   3. run the complete pilot acceptance (preflight, then the full run) with an
#      owned PostgreSQL 18 cluster and a loopback EVM.
#
# State lives under $PILOT_DATA (a volume): the ptau file and the development
# artifacts are reused by later runs; every run gets a new output directory.
set -euo pipefail

DATA="${PILOT_DATA:-/data}"
PTAU="$DATA/ppot_0080_17.ptau"
PTAU_URL="https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_17.ptau"
PTAU_SHA256="f807e065fde53f72f4bf4d57140fab85b26daa6cc95bdfec7cce93622b3a367c"
ARTIFACTS="$DATA/development-artifacts"
POSTGRES_BIN="${POSTGRES_BIN:-/usr/lib/postgresql/18/bin}"
PYTHON="${PILOT_PYTHON:-.venv/bin/python}"

if [[ "$(id -u)" -eq 0 ]]; then
    echo "error: run as an unprivileged user; PostgreSQL refuses to start as root" >&2
    exit 2
fi
if [[ ! -d "$DATA" || ! -w "$DATA" ]]; then
    echo "error: $DATA must be a writable directory (mount a volume there)" >&2
    exit 2
fi

echo "==> Development-only run: keys generated here are UNAPPROVED and must never be used in production."

ptau_ok() { echo "$PTAU_SHA256  $PTAU" | sha256sum --check --status; }
if [[ ! -f "$PTAU" ]] || ! ptau_ok; then
    echo "==> Downloading the pinned powers-of-tau file"
    rm -f "$PTAU.partial"
    curl --fail --location --max-time 900 "$PTAU_URL" -o "$PTAU.partial"
    mv "$PTAU.partial" "$PTAU"
fi
if ! ptau_ok; then
    echo "error: powers-of-tau file does not match its pinned SHA-256" >&2
    exit 1
fi

# Compute a deterministic fingerprint of every circuit source, compiler binary/version,
# build script, lockfile, and powers-of-tau pin that affects generated development artifacts.
compute_build_fingerprint() {
    local circom_bin node_bin circom_hash node_hash digest
    circom_bin="$(command -v circom || true)"
    node_bin="$(command -v node || true)"
    if [[ -z "$circom_bin" || -z "$node_bin" ]]; then
        echo "error: circom and node must be on PATH to fingerprint development artifacts" >&2
        exit 1
    fi
    read -r circom_hash _ < <(sha256sum "$circom_bin")
    read -r node_hash _ < <(sha256sum "$node_bin")
    local profile_fingerprint
    profile_fingerprint="$("$PYTHON" -c "from src.policy.model import POLICY_SCHEMA_DIGEST; from src.prover.pilot_compliance import PROFILE, PUBLIC_SIGNALS; print(PROFILE, POLICY_SCHEMA_DIGEST, ','.join(PUBLIC_SIGNALS))")"
    read -r digest _ < <(
        {
            printf 'ptau_sha256=%s\n' "$PTAU_SHA256"
            printf 'profile_fingerprint=%s\n' "$profile_fingerprint"
            printf 'circom_version=%s\n' "$("$circom_bin" --version)"
            printf 'circom_bin=%s\n' "$circom_hash"
            printf 'node_version=%s\n' "$("$node_bin" --version)"
            printf 'node_bin=%s\n' "$node_hash"
            local f
            for f in \
                scripts/test_development_circuits.py \
                scripts/generate_verifier.mjs \
                src/policy/model.py \
                src/prover/pilot_compliance.py \
                src/prover/generated_signals.py \
                src/prover/pilot_artifacts.py \
                package.json \
                package-lock.json \
                pyproject.toml \
                uv.lock \
                node_modules/snarkjs/build/cli.cjs; do
                if [[ -f "$f" ]]; then
                    sha256sum "$f"
                fi
            done
            if [[ -d circuits ]]; then
                LC_ALL=C find circuits -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum
            fi
            if [[ -d node_modules/circomlib/circuits ]]; then
                LC_ALL=C find node_modules/circomlib/circuits -type f -name '*.circom' -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum
            fi
        } | sha256sum
    )
    printf '%s\n' "$digest"
}

BUILD_FINGERPRINT="$(compute_build_fingerprint)"

# The builder requires a new directory. A finished build records its input fingerprint
# so neither an interrupted build nor stale artifacts from an older image are reused.
STORED_FINGERPRINT=""
if [[ -f "$ARTIFACTS/.complete" ]]; then
    IFS= read -r STORED_FINGERPRINT < "$ARTIFACTS/.complete" || true
fi
if [[ -z "$STORED_FINGERPRINT" || "$STORED_FINGERPRINT" != "$BUILD_FINGERPRINT" ]]; then
    if [[ -e "$ARTIFACTS" ]]; then
        if [[ -f "$ARTIFACTS/.complete" ]]; then
            echo "==> Circuit/compiler/lockfile inputs changed; rotating stale development artifacts"
            mv "$ARTIFACTS" "$ARTIFACTS.stale.$(date -u +%Y%m%dT%H%M%SZ).$$"
        else
            mv "$ARTIFACTS" "$ARTIFACTS.incomplete.$(date -u +%Y%m%dT%H%M%SZ).$$"
        fi
    fi
    echo "==> Building unapproved development circuits and keys (several minutes)"
    "$PYTHON" scripts/test_development_circuits.py "$ARTIFACTS" --prepared-ptau "$PTAU"
    printf '%s\n' "$BUILD_FINGERPRINT" > "$ARTIFACTS/.complete.tmp"
    mv "$ARTIFACTS/.complete.tmp" "$ARTIFACTS/.complete"
else
    echo "==> Reusing development artifacts in $ARTIFACTS (fingerprint ${BUILD_FINGERPRINT:0:12})"
fi

RUN_DIR="$DATA/runs/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$DATA/runs"
# A short TMPDIR keeps the private PostgreSQL socket path within its length limit.
export TMPDIR="${TMPDIR:-/tmp}"

echo "==> Preflight"
"$PYTHON" scripts/test_pilot_local.py "$ARTIFACTS/pilot" "$RUN_DIR" --postgres-bin "$POSTGRES_BIN" --preflight
echo "==> Pilot acceptance run"
"$PYTHON" scripts/test_pilot_local.py "$ARTIFACTS/pilot" "$RUN_DIR" --postgres-bin "$POSTGRES_BIN"

echo "==> Done. Synthetic reports: $RUN_DIR/pilot/reports and $RUN_DIR/pilot/run.json"
echo "    Keep $RUN_DIR/pilot/private and the PostgreSQL files private; share reports only."
