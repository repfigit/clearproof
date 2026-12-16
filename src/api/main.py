"""
FastAPI entrypoint for the ZK Travel Rule Compliance Bridge.

Creates the application with CORS middleware, includes all routers,
and configures startup/shutdown lifecycle events.
"""

import logging
import os
from contextlib import asynccontextmanager

import jwt
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.datastructures import MutableHeaders

from src.api.config import (
    AuthConfig,
    EventConfig,
    FireblocksConfig,
    WalletOwnershipConfig,
    build_wallet_web3,
    close_wallet_web3,
)
from src.api.middleware.body_limit import RequestBodyLimitMiddleware
from src.api.middleware.rate_limit import parse_trusted_proxies
from src.api.openapi import PilotAPI
from src.api.routes.admin_api_keys import router as admin_api_keys_router
from src.api.routes.audit import evidence_router
from src.api.routes.audit import router as audit_router
from src.api.routes.auth import router as auth_router
from src.api.routes.authorization import router as authorization_router
from src.api.routes.bilateral import router as bilateral_router
from src.api.routes.custody import router as custody_router
from src.api.routes.discovery import HpkePublicKeyCache
from src.api.routes.discovery import router as discovery_router
from src.api.routes.enrollment import router as enrollment_router
from src.api.routes.events import router as events_router
from src.api.routes.fireblocks import router as fireblocks_router
from src.api.routes.health import router as health_router
from src.api.routes.pilot_proof import router as pilot_proof_router
from src.api.routes.policy import router as policy_router
from src.api.routes.proof_jobs import router as proof_jobs_router
from src.api.routes.readiness import router as readiness_router
from src.api.routes.roots_quorum import router as roots_quorum_router
from src.api.routes.sanctions_rescreen import router as sanctions_rescreen_router
from src.api.routes.transfer_sessions import router as transfer_sessions_router
from src.api.routes.trust_profiles import router as trust_profiles_router
from src.api.routes.usage import router as usage_router
from src.api.routes.wallet_ownership import router as wallet_ownership_router
from src.api.runtime_bootstrap import (
    load_audit_checkpoint_signers,
    load_bilateral_endpoints,
    load_custody_integrations,
    load_declarative_runtimes,
    load_evidence_recipients,
    load_root_quorum_policies,
)
from src.api.target_configuration import (
    load_authorization_targets,
    load_inspection_targets,
    load_operator_runtimes,
)
from src.auth.siwe_auth import SIWEAuth
from src.chain.wallet_account import WalletAccountRPCError, assert_rpc_chain_id
from src.services.event_ingestion import validate_provider_authority_bindings
from src.services.proving_configuration import load_proving_targets
from src.storage.api_state import PostgresRateLimitStore
from src.storage.database import Database
from src.storage.key_provider import KeyProviderError, load_key_provider_from_env
from src.storage.keyring import load_keyring
from src.storage.pilot_cipher import RecordCipher
from src.version import VERSION

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan: startup and shutdown hooks."""
    logger.info(
        "ZK Travel Rule Compliance Bridge starting — version %s",
        app.version,
    )
    logger.info("Circuit artifacts dir: %s", os.getenv("CIRCUIT_ARTIFACTS_DIR", "./artifacts"))

    pii_key = os.getenv("PII_MASTER_KEY", "")
    if not pii_key:
        raise RuntimeError(
            "PII_MASTER_KEY environment variable is required. Set a stable 32+ byte key for PII encryption."
        )
    is_valid_hex = len(pii_key) == 64
    if is_valid_hex:
        try:
            bytes.fromhex(pii_key)
        except ValueError:
            is_valid_hex = False
    is_valid_utf8 = len(pii_key.encode("utf-8")) >= 32
    if not is_valid_hex and not is_valid_utf8:
        raise RuntimeError(
            "PII_MASTER_KEY does not meet minimum entropy requirements. "
            "Provide either exactly 64 hex characters (32 bytes decoded) "
            "or a value that is at least 32 bytes when UTF-8 encoded."
        )

    # Derive the advertised HPKE key once here; requests only read the cache.
    # Unset keys are allowed (discovery answers 503), invalid keys stop startup.
    hpke_public_key = HpkePublicKeyCache()
    hpke_public_key.get()

    # Construct shared cipher and runtime configs once during startup so route
    # handlers read app.state instead of re-parsing environment variables per request.
    keyring = load_keyring()
    try:
        key_provider = load_key_provider_from_env(keyring)
    except KeyProviderError as exc:
        raise RuntimeError("Invalid KMS key provider configuration") from exc
    record_cipher = RecordCipher(keyring, key_provider=key_provider)
    try:
        auth_config = AuthConfig.from_env()
        auth_config.validate_for_startup(has_database=bool(os.getenv("DATABASE_URL")))
    except (ValueError, TypeError) as exc:
        raise RuntimeError("Invalid authentication configuration") from exc
    try:
        parse_trusted_proxies()
    except ValueError as exc:
        raise RuntimeError("Invalid RATE_LIMIT_TRUSTED_PROXIES configuration") from exc
    try:
        siwe_auth = SIWEAuth(
            domain=auth_config.siwe_domain,
            allowed_addresses=auth_config.siwe_allowed_addresses if auth_config.auth_mode.lower() == "siwe" else None,
        )
    except ValueError as exc:
        raise RuntimeError("Invalid SIWE session configuration") from exc
    try:
        event_config = EventConfig.from_env()
    except (KeyError, ValueError, TypeError, RuntimeError, RecursionError) as exc:
        raise RuntimeError("Invalid pilot event configuration") from exc
    try:
        fireblocks_config = FireblocksConfig.from_env()
    except (KeyError, ValueError, TypeError, RuntimeError, RecursionError, jwt.PyJWTError) as exc:
        raise RuntimeError("Invalid Fireblocks relay configuration") from exc
    try:
        audit_checkpoint_signers = load_audit_checkpoint_signers()
    except (KeyError, ValueError, TypeError, RecursionError) as exc:
        raise RuntimeError("Invalid audit checkpoint signer configuration") from exc
    try:
        custody_integrations = load_custody_integrations()
    except (KeyError, ValueError, TypeError, RecursionError) as exc:
        raise RuntimeError("Invalid custody integration configuration") from exc
    try:
        root_quorum_policies = load_root_quorum_policies()
    except (KeyError, ValueError, TypeError, RecursionError) as exc:
        raise RuntimeError("Invalid root quorum policy configuration") from exc
    try:
        evidence_recipients = load_evidence_recipients()
    except (KeyError, ValueError, TypeError, RecursionError) as exc:
        raise RuntimeError("Invalid evidence recipient configuration") from exc
    try:
        declarative_runtimes = load_declarative_runtimes()
    except (KeyError, ValueError, TypeError, RuntimeError, OSError, RecursionError) as exc:
        raise RuntimeError("Invalid declarative runtime configuration") from exc
    try:
        wallet_ownership_config = WalletOwnershipConfig.optional_from_env()
    except (KeyError, ValueError, TypeError) as exc:
        raise RuntimeError("Invalid wallet ownership configuration") from exc
    try:
        wallet_web3 = build_wallet_web3()
    except (ValueError, TypeError, RuntimeError) as exc:
        raise RuntimeError("Invalid wallet ownership RPC configuration") from exc
    if wallet_web3 is not None:
        if wallet_ownership_config is None:
            await close_wallet_web3(wallet_web3)
            raise RuntimeError("Invalid wallet ownership RPC configuration: PILOT_CHAIN_ID is required")
        try:
            await assert_rpc_chain_id(wallet_web3, wallet_ownership_config.chain_id)
        except (WalletAccountRPCError, ValueError) as exc:
            await close_wallet_web3(wallet_web3)
            raise RuntimeError("Invalid wallet ownership RPC configuration") from exc

    db = None
    app.state.db = None
    app.state.rate_limit_store = None
    app.state.record_cipher = record_cipher
    app.state.key_provider = key_provider
    app.state.auth_config = auth_config
    app.state.siwe_auth = siwe_auth
    app.state.event_config = event_config
    app.state.fireblocks_config = fireblocks_config
    app.state.audit_checkpoint_signers = audit_checkpoint_signers or None
    app.state.custody_integrations = custody_integrations or None
    app.state.root_quorum_policies = root_quorum_policies or None
    app.state.evidence_recipients = evidence_recipients or None
    app.state.bilateral_senders = None
    app.state.bilateral_receivers = None
    app.state.wallet_web3 = wallet_web3
    app.state.wallet_ownership_config = wallet_ownership_config
    app.state.hpke_public_key = hpke_public_key
    app.state.pilot_runtimes = declarative_runtimes or None
    try:
        db_url = os.getenv("DATABASE_URL")
        if db_url:
            pool_min = int(os.getenv("DB_POOL_MIN", "2"))
            pool_max = int(os.getenv("DB_POOL_MAX", "10"))
            db = Database(pool_min=pool_min, pool_max=pool_max)
            await db.connect()
            app.state.db = db
            app.state.rate_limit_store = PostgresRateLimitStore(db)
            siwe_auth.bind_database(db)
            logger.info("Database connected")
        else:
            logger.warning(
                "DATABASE_URL not set — running with process-local in-memory fallback for rate limits and SIWE sessions"
            )
        if os.getenv("PILOT_PROVING_FACTORY"):
            app.state.pilot_proving_targets = await load_proving_targets(db, record_cipher)
        # Operator-owned trust for the current-profile routes. Unset leaves the
        # capability unconfigured (503); a set factory that fails stops startup.
        if os.getenv("PILOT_INSPECTION_FACTORY"):
            app.state.pilot_inspection_targets = await load_inspection_targets(db, record_cipher)
        if os.getenv("PILOT_AUTHORIZATION_FACTORY"):
            app.state.pilot_authorization_targets = await load_authorization_targets(db, record_cipher)
        if os.getenv("PILOT_RUNTIME_FACTORY"):
            factory_runtimes = await load_operator_runtimes(db, record_cipher)
            merged_runtimes = dict(declarative_runtimes)
            for tenant_id, runtime in factory_runtimes.items():
                if tenant_id in merged_runtimes:
                    raise RuntimeError("Duplicate runtime configured in both PILOT_RUNTIME_CONFIG and factory")
                merged_runtimes[tenant_id] = runtime
            app.state.pilot_runtimes = merged_runtimes
        try:
            bilateral_senders, bilateral_receivers = await load_bilateral_endpoints(db, record_cipher)
        except (KeyError, ValueError, TypeError, RuntimeError, RecursionError) as exc:
            raise RuntimeError("Invalid bilateral endpoint configuration") from exc
        app.state.bilateral_senders = bilateral_senders or None
        app.state.bilateral_receivers = bilateral_receivers or None
        if event_config.authorities:
            required_sources = []
            if fireblocks_config is not None:
                for item in fireblocks_config.integrations:
                    sc = item.binding.scope
                    required_sources.append(
                        (sc.tenant_id, sc.chain_id, sc.registry_address, item.binding.source_id, "fireblocks")
                    )
            for rt in custody_integrations.values():
                sc = rt.binding.scope
                required_sources.append(
                    (sc.tenant_id, sc.chain_id, sc.registry_address, rt.binding.source_id, "custody")
                )
            for tenant_id, sender_cfg in bilateral_senders.items():
                sc = sender_cfg.scope
                required_sources.append(
                    (
                        tenant_id,
                        sc.chain_id if sc is not None else None,
                        sc.registry_address if sc is not None else None,
                        sender_cfg.source_id,
                        "bilateral",
                    )
                )
            for recv_cfg in bilateral_receivers.values():
                if recv_cfg.events is not None:
                    required_sources.append(
                        (recv_cfg.events.principal.tenant_id, None, None, recv_cfg.source_id, "bilateral")
                    )
            try:
                validate_provider_authority_bindings(event_config.authorities, required_sources=required_sources)
            except ValueError as exc:
                raise RuntimeError("Invalid pilot event configuration") from exc
        yield
    finally:
        app.state.db = None
        app.state.rate_limit_store = None
        app.state.record_cipher = None
        app.state.key_provider = None
        app.state.auth_config = None
        app.state.siwe_auth = None
        app.state.event_config = None
        app.state.fireblocks_config = None
        app.state.audit_checkpoint_signers = None
        app.state.custody_integrations = None
        app.state.root_quorum_policies = None
        app.state.evidence_recipients = None
        app.state.bilateral_senders = None
        app.state.bilateral_receivers = None
        app.state.wallet_web3 = None
        app.state.wallet_ownership_config = None
        app.state.hpke_public_key = None
        app.state.pilot_runtimes = None
        await close_wallet_web3(wallet_web3)
        if db is not None:
            await db.close()
        logger.info("ZK Travel Rule Compliance Bridge shutting down.")


class SecurityHeadersMiddleware:
    """Attach baseline HTTP security headers to every API response."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("X-Content-Type-Options", "nosniff")
                headers.setdefault("Referrer-Policy", "no-referrer")
                headers.setdefault("X-Frame-Options", "DENY")
                headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
                headers.setdefault("Cache-Control", "no-store")
            await send(message)

        await self.app(scope, receive, send_with_headers)


def create_app() -> FastAPI:
    """Build and return the configured FastAPI application."""
    app = PilotAPI(
        title="ZK Travel Rule Compliance Bridge",
        version=VERSION,
        description=(
            "Development tools for proof inspection, tenant-scoped policy evaluation and encrypted transfer evidence."
        ),
        lifespan=lifespan,
    )

    allowed_origins = os.getenv("CORS_ALLOWED_ORIGINS", "http://localhost:3000").split(",")
    if "*" in allowed_origins:
        logger.warning(
            "CORS_ALLOWED_ORIGINS contains '*' with allow_credentials=True. "
            "This is insecure and not permitted — removing wildcard."
        )
        allowed_origins = [o for o in allowed_origins if o != "*"]
        if not allowed_origins:
            allowed_origins = ["http://localhost:3000"]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Idempotency-Key", "X-API-Key"],
    )
    app.add_middleware(SecurityHeadersMiddleware)
    # Added last so it is outermost: oversized bodies are refused before anything reads them.
    app.add_middleware(RequestBodyLimitMiddleware)

    app.include_router(health_router)
    app.include_router(readiness_router)
    app.include_router(auth_router)
    app.include_router(discovery_router)
    app.include_router(enrollment_router)
    app.include_router(wallet_ownership_router)
    app.include_router(policy_router)
    app.include_router(pilot_proof_router)
    app.include_router(proof_jobs_router)
    app.include_router(authorization_router)
    app.include_router(trust_profiles_router)
    app.include_router(transfer_sessions_router)
    app.include_router(bilateral_router)
    app.include_router(audit_router)
    app.include_router(evidence_router)
    app.include_router(admin_api_keys_router)
    app.include_router(custody_router)
    app.include_router(roots_quorum_router)
    app.include_router(sanctions_rescreen_router)
    app.include_router(usage_router)
    app.include_router(events_router)
    app.include_router(fireblocks_router)

    return app


app = create_app()
