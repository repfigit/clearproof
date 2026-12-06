"""
Shared pytest fixtures for the ZK Travel Rule Compliance Bridge test suite.

Provides environment defaults and reusable fixtures (HPKE keypairs, wallet
enrollment) across unit, integration, and compliance tests.

Happy-path pilot-transfer-v3 proofs come from the deterministic synthetic
witness in ``tests/unit/test_pilot_compliance.py`` (``synthetic_case``) and the
pilot mock provers in the pilot tests; nothing requires real circuit
compilation. The legacy 16-signal ``mock_prover``, ``ComplianceProof`` and
``HybridPayload`` fixtures were removed with the retired legacy profile and
the AES-256-GCM v1 envelope.
"""

from __future__ import annotations

import os
from unittest.mock import patch

import pytest

# Auth configuration is read at import time. Establish the synthetic test
# defaults before any test module imports the API, regardless of collection order.
os.environ.setdefault("PII_MASTER_KEY", "a" * 64)
os.environ.setdefault("AUTH_MODE", "api-key")
os.environ.setdefault("API_KEY", "test-api-key-for-integration")
os.environ.setdefault("PILOT_CHAIN_ID", "31337")
os.environ.setdefault("PILOT_REGISTRY_ADDRESS", "0x" + "1" * 40)
os.environ.setdefault("API_KEY_TENANT_ID", "test-tenant")
os.environ.setdefault("API_KEY_ACTOR_ID", "test-actor")
os.environ.setdefault(
    "API_KEY_ROLES",
    "credential:issue,credential:revoke,proof:generate,proof:inspect,evidence:export",
)
os.environ.setdefault(
    "API_KEY_ISSUER_DIDS",
    "did:web:issuer.example.com,did:web:test-issuer.example.com",
)

# ---------------------------------------------------------------------------
# HPKE fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def hpke_recipient_keypair() -> tuple[bytes, bytes]:
    """Synthetic X25519 (private, public) keypair for the beneficiary VASP."""
    from src.sar.hpke_envelope import generate_keypair

    return generate_keypair()


# ---------------------------------------------------------------------------
# Environment helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_rate_limiters():
    """Clear all module-level rate limiter stores between tests for order independence."""
    from src.api.middleware.rate_limit import reset_all_limiters

    reset_all_limiters()
    yield
    reset_all_limiters()


@pytest.fixture(autouse=True)
def _set_test_env(tmp_path):
    """Set environment variables for test isolation."""
    artifacts_dir = str(tmp_path / "artifacts")
    os.makedirs(artifacts_dir, exist_ok=True)
    with patch.dict(
        os.environ,
        {
            "ZK_ARTIFACTS_DIR": artifacts_dir,
            "VASP_DID": "did:web:test-vasp.example.com",
        },
    ):
        yield


@pytest.fixture
def wallet_enrollment():
    """Synthetic EOA and enrollment shared by wallet-extension boundary tests."""
    from eth_account import Account

    from src.auth.principal import Principal
    from src.protocol.credential import PilotCredential, holder_commitment
    from src.protocol.enrollment import EnrollmentConsent

    wallet = Account.create()
    credential = PilotCredential(
        tenant_id="wallet-tenant",
        credential_nonce="ab" * 32,
        issuer_did="did:web:issuer.example",
        subject_wallet=wallet.address.lower(),
        holder_commitment=holder_commitment("123456"),
        jurisdiction="US",
        kyc_tier=2,
        sanctions_clear=True,
        issued_at=1000,
        expires_at=200000,
    )
    consent = EnrollmentConsent(
        credential=credential, chain_id=31337, registry_address="0x" + "1" * 40, consent_expires_at=1500
    )
    principal = Principal(
        tenant_id=credential.tenant_id,
        actor_id="issuer-actor",
        roles=("credential:issue", "credential:revoke", "evidence:decrypt"),
        issuer_dids=(credential.issuer_did,),
    )
    return wallet, consent, principal


# CI gate jobs: their tests skip themselves when PostgreSQL, circom or other real dependencies
# are missing, so a misconfigured gate job would otherwise pass green having exercised nothing.
#   CLEARPROOF_FAIL_ON_SKIP=1              fail if any test skipped
#   CLEARPROOF_FAIL_ON_SKIP_REASON=<text>  fail if a skip reason contains <text> (case-insensitive),
#                                          for gates that legitimately skip tests owned by other jobs
def _skip_reason(report) -> str:
    longrepr = report.longrepr
    return str(longrepr[2] if isinstance(longrepr, tuple) and len(longrepr) == 3 else longrepr)


def pytest_sessionfinish(session, exitstatus):
    fail_all = os.environ.get("CLEARPROOF_FAIL_ON_SKIP") == "1"
    needle = os.environ.get("CLEARPROOF_FAIL_ON_SKIP_REASON", "").strip().lower()
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    if exitstatus != 0 or not (fail_all or needle) or reporter is None:
        return
    skipped = reporter.stats.get("skipped", [])
    offending = skipped if fail_all else [r for r in skipped if needle in _skip_reason(r).lower()]
    if offending:
        reporter.write_line(f"CLEARPROOF gate: {len(offending)} test(s) skipped for a required dependency", red=True)
        for report in offending[:20]:
            reporter.write_line(f"  {report.nodeid}: {_skip_reason(report)}", red=True)
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
