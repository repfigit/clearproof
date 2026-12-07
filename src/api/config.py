"""Startup-loaded runtime configuration objects stored on ``app.state``.

All environment-derived API configuration (auth settings, event authorities and
investigation links, Fireblocks relay integrations, wallet ownership chain
binding, and the shared ``RecordCipher``) is loaded once during FastAPI lifespan
startup and attached to ``app.state``. Route handlers and middleware read from ``request.app.state``
instead of re-parsing environment variables or constructing ``RecordCipher`` on
every request.
"""

from __future__ import annotations

import json
import math
import os
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Mapping, Optional

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import HTTPException, Request
from pydantic import Field, model_validator

from src.adapters.fireblocks import FireblocksBinding, FireblocksVerifier
from src.protocol.transfer import Epoch, OpaqueId, Record
from src.prover.pilot_artifacts import strict_json
from src.reconciliation.provider_links import ScopedProviderLink
from src.storage.pilot_cipher import RecordCipher

if TYPE_CHECKING:
    from src.services.event_ingestion import EventAuthority

# ---------------------------------------------------------------------------
# Auth configuration
# ---------------------------------------------------------------------------


VALID_AUTH_MODES: frozenset[str] = frozenset({"api-key", "jwt", "siwe"})


def _validate_es256_public_key_pem(pem: str, *, label: str) -> None:
    try:
        key = serialization.load_pem_public_key(pem.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise ValueError(f"{label} must be a valid PEM-encoded public key") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError(f"{label} must be an ES256 (P-256) public key")


def _parse_jwt_public_keys(raw: Optional[str]) -> tuple[tuple[str, str], ...]:
    if not raw:
        return ()
    parsed = json.loads(raw)
    if not isinstance(parsed, dict) or not parsed or len(parsed) > 64:
        raise ValueError("JWT_PUBLIC_KEYS must be a non-empty JSON object mapping kid to PEM")
    entries: list[tuple[str, str]] = []
    for kid, pem in sorted(parsed.items()):
        if not isinstance(kid, str) or not kid or not isinstance(pem, str) or not pem:
            raise ValueError("JWT_PUBLIC_KEYS entries must map non-empty kid to PEM string")
        entries.append((kid, pem))
    return tuple(entries)


@dataclass(frozen=True, repr=False)
class AuthConfig:
    """Authentication and static API-key / SIWE principal scope loaded at startup."""

    auth_mode: str = "api-key"
    api_key: str = ""
    jwt_public_key: Optional[str] = None
    jwt_public_keys: tuple[tuple[str, str], ...] = ()
    jwt_issuer: str = "zk-travel-rule"
    jwt_audience: str = "zk-travel-rule-api"
    siwe_domain: str = "localhost"
    api_key_tenant_id: Optional[str] = None
    api_key_actor_id: Optional[str] = None
    api_key_roles: tuple[str, ...] = ()
    api_key_issuer_dids: tuple[str, ...] = ()
    api_key_delegable_actors: tuple[str, ...] = ()
    siwe_tenant_id: Optional[str] = None
    siwe_actor_id: Optional[str] = None
    siwe_roles: tuple[str, ...] = ()
    siwe_issuer_dids: tuple[str, ...] = ()
    siwe_delegable_actors: tuple[str, ...] = ()
    siwe_allowed_addresses: tuple[str, ...] = ()

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> AuthConfig:
        source = os.environ if env is None else env
        return cls(
            auth_mode=source.get("AUTH_MODE", "api-key").strip().lower(),
            api_key=source.get("API_KEY", ""),
            jwt_public_key=source.get("JWT_PUBLIC_KEY"),
            jwt_public_keys=_parse_jwt_public_keys(source.get("JWT_PUBLIC_KEYS")),
            jwt_issuer=source.get("JWT_ISSUER", "zk-travel-rule"),
            jwt_audience=source.get("JWT_AUDIENCE", "zk-travel-rule-api"),
            siwe_domain=source.get("SIWE_DOMAIN", "localhost"),
            api_key_tenant_id=source.get("API_KEY_TENANT_ID"),
            api_key_actor_id=source.get("API_KEY_ACTOR_ID"),
            api_key_roles=tuple(r for r in source.get("API_KEY_ROLES", "").split(",") if r),
            api_key_issuer_dids=tuple(d for d in source.get("API_KEY_ISSUER_DIDS", "").split(",") if d),
            api_key_delegable_actors=tuple(
                a.strip() for a in source.get("API_KEY_DELEGABLE_ACTORS", "").split(",") if a.strip()
            ),
            siwe_tenant_id=source.get("SIWE_TENANT_ID"),
            siwe_actor_id=source.get("SIWE_ACTOR_ID"),
            siwe_roles=tuple(r.strip() for r in source.get("SIWE_ROLES", "").split(",") if r.strip()),
            siwe_issuer_dids=tuple(d.strip() for d in source.get("SIWE_ISSUER_DIDS", "").split(",") if d.strip()),
            siwe_delegable_actors=tuple(
                a.strip() for a in source.get("SIWE_DELEGABLE_ACTORS", "").split(",") if a.strip()
            ),
            siwe_allowed_addresses=_parse_siwe_allowed_addresses(source.get("SIWE_ALLOWED_ADDRESSES")),
        )

    def validate_for_startup(self, *, has_database: bool = False) -> None:
        """Fail closed at API startup on unsupported AUTH_MODE or missing/invalid verification keys."""
        mode = self.auth_mode.strip().lower()
        if mode not in VALID_AUTH_MODES:
            raise ValueError(f"Unsupported AUTH_MODE: {self.auth_mode!r}")
        if mode == "jwt":
            has_single = bool(self.jwt_public_key and self.jwt_public_key.strip())
            has_multi = bool(self.jwt_public_keys)
            if not has_single and not has_multi:
                raise ValueError("AUTH_MODE=jwt requires JWT_PUBLIC_KEY or JWT_PUBLIC_KEYS")
            if has_single:
                _validate_es256_public_key_pem(self.jwt_public_key, label="JWT_PUBLIC_KEY")
            for kid, pem in self.jwt_public_keys:
                _validate_es256_public_key_pem(pem, label=f"JWT_PUBLIC_KEYS[{kid}]")
        elif mode == "api-key" and not self.api_key and not has_database:
            raise ValueError("AUTH_MODE=api-key requires API_KEY when DATABASE_URL is unset")


_SIWE_ADDRESS_RE = re.compile(r"^0x[0-9a-f]{40}$")


def _parse_siwe_allowed_addresses(raw: Optional[str]) -> tuple[str, ...]:
    """Parse ``SIWE_ALLOWED_ADDRESSES`` into lowercased 0x-prefixed addresses.

    Malformed entries are dropped rather than widened: an entry that is not
    exactly ``0x`` plus 40 hex characters can never match a session address.
    """
    addresses = []
    for item in (raw or "").split(","):
        candidate = item.strip().lower()
        if _SIWE_ADDRESS_RE.fullmatch(candidate):
            addresses.append(candidate)
    return tuple(dict.fromkeys(addresses))


def _state_has_attr(state: Any, name: str) -> bool:
    """Return True if ``name`` was explicitly set on ``state`` (even to ``None``)."""
    backing = getattr(state, "_state", None)
    if isinstance(backing, dict):
        return name in backing
    return hasattr(state, name)


def _request_app_state(request: Optional[Request]):
    if request is None:
        return None
    try:
        app = getattr(request, "app", None)
    except KeyError:
        return None
    return getattr(app, "state", None) if app is not None else None


_AUTH_DEFAULTS_PROVIDER: Optional[Callable[[], dict[str, Any]]] = None


def register_auth_defaults_provider(provider: Callable[[], dict[str, Any]]) -> None:
    """Register the auth-middleware module-global fallback without a circular import."""
    global _AUTH_DEFAULTS_PROVIDER
    _AUTH_DEFAULTS_PROVIDER = provider


def get_auth_config(request: Optional[Request] = None) -> AuthConfig:
    """Return ``app.state.auth_config`` when populated, lazily resolving when absent.

    During normal serving, lifespan populates ``app.state.auth_config``. When a
    bare ``FastAPI()`` or synthetic ``Request`` is used without lifespan, this
    falls back to the registered auth defaults provider (if loaded) or env vars
    (never raising ``AttributeError``).
    """
    state = _request_app_state(request)
    if state is not None and _state_has_attr(state, "auth_config"):
        config = getattr(state, "auth_config", None)
        if isinstance(config, AuthConfig):
            return config

    defaults = (
        _AUTH_DEFAULTS_PROVIDER()
        if _AUTH_DEFAULTS_PROVIDER is not None
        else {
            "auth_mode": os.getenv("AUTH_MODE", "api-key"),
            "api_key": os.getenv("API_KEY", ""),
            "jwt_public_key": os.getenv("JWT_PUBLIC_KEY"),
            "jwt_issuer": os.getenv("JWT_ISSUER", "zk-travel-rule"),
            "jwt_audience": os.getenv("JWT_AUDIENCE", "zk-travel-rule-api"),
        }
    )

    return AuthConfig(
        auth_mode=defaults["auth_mode"],
        api_key=defaults["api_key"],
        jwt_public_key=defaults["jwt_public_key"],
        jwt_issuer=defaults["jwt_issuer"],
        jwt_audience=defaults["jwt_audience"],
        siwe_domain=os.environ.get("SIWE_DOMAIN", "localhost"),
        api_key_tenant_id=os.getenv("API_KEY_TENANT_ID"),
        api_key_actor_id=os.getenv("API_KEY_ACTOR_ID"),
        api_key_roles=tuple(r for r in os.getenv("API_KEY_ROLES", "").split(",") if r),
        api_key_issuer_dids=tuple(d for d in os.getenv("API_KEY_ISSUER_DIDS", "").split(",") if d),
        api_key_delegable_actors=tuple(
            a.strip() for a in os.getenv("API_KEY_DELEGABLE_ACTORS", "").split(",") if a.strip()
        ),
        siwe_tenant_id=os.getenv("SIWE_TENANT_ID"),
        siwe_actor_id=os.getenv("SIWE_ACTOR_ID"),
        siwe_roles=tuple(r.strip() for r in os.getenv("SIWE_ROLES", "").split(",") if r.strip()),
        siwe_issuer_dids=tuple(d.strip() for d in os.getenv("SIWE_ISSUER_DIDS", "").split(",") if d.strip()),
        siwe_delegable_actors=tuple(a.strip() for a in os.getenv("SIWE_DELEGABLE_ACTORS", "").split(",") if a.strip()),
        siwe_allowed_addresses=_parse_siwe_allowed_addresses(os.getenv("SIWE_ALLOWED_ADDRESSES")),
    )


resolve_auth_config = get_auth_config


def get_siwe_auth(request: Optional[Request] = None):
    """Return ``app.state.siwe_auth`` if set, lazily constructing and caching it when absent."""
    from src.auth.siwe_auth import SIWEAuth
    from src.storage.database import Database

    state = _request_app_state(request)
    if state is not None and _state_has_attr(state, "siwe_auth"):
        existing = getattr(state, "siwe_auth", None)
        if isinstance(existing, SIWEAuth):
            return existing
    config = resolve_auth_config(request)
    db = getattr(state, "db", None) if state is not None else None
    ready_db = db if isinstance(db, Database) and db.is_ready else None
    instance = SIWEAuth(
        domain=config.siwe_domain,
        db=ready_db,
        allowed_addresses=config.siwe_allowed_addresses if config.auth_mode.lower() == "siwe" else None,
    )
    if state is not None and not _state_has_attr(state, "siwe_auth"):
        state.siwe_auth = instance
    return instance


# ---------------------------------------------------------------------------
# Event / investigation configuration
# ---------------------------------------------------------------------------


class AuthorityConfig(Record):
    authorities: tuple[Any, ...] = Field(max_length=256)


class LinkConfig(Record):
    links: tuple[ScopedProviderLink, ...] = Field(max_length=256)


def _authority_config_model() -> type[Record]:
    from src.services.event_ingestion import EventAuthority

    class _AuthorityConfig(Record):
        authorities: tuple[EventAuthority, ...] = Field(max_length=256)

    _AuthorityConfig.model_rebuild(_types_namespace={"EventAuthority": EventAuthority})
    return _AuthorityConfig


@dataclass(frozen=True)
class EventConfig:
    """Parsed pilot event authorities and optional investigation provider links.

    ``authorities`` is ``None`` when ``PILOT_EVENT_AUTHORITIES`` was unset
    (ingestion endpoints fail closed with 503 while read-only investigation
    remains available).
    """

    authorities: Optional[tuple[EventAuthority, ...]] = None
    links: tuple[ScopedProviderLink, ...] = ()

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> EventConfig:
        source = os.environ if env is None else env
        authorities: Optional[tuple[EventAuthority, ...]] = None
        if "PILOT_EVENT_AUTHORITIES" in source:
            raw = source["PILOT_EVENT_AUTHORITIES"].encode()
            strict_json(raw, limit=65536)
            authorities = _authority_config_model().model_validate_json(raw).authorities

        links: tuple[ScopedProviderLink, ...] = ()
        if "PILOT_INVESTIGATION_LINKS" in source:
            raw_links = source["PILOT_INVESTIGATION_LINKS"].encode()
            strict_json(raw_links, limit=65536)
            links = LinkConfig.model_validate_json(raw_links).links

        return cls(authorities=authorities, links=links)


# ---------------------------------------------------------------------------
# Fireblocks relay configuration
# ---------------------------------------------------------------------------


class FireblocksIntegration(Record):
    integration_id: OpaqueId
    binding: FireblocksBinding
    jwks: dict
    key_valid_from_ms: Epoch
    key_valid_until_ms: Epoch
    max_age_ms: int = Field(ge=1, le=30 * 86400000)


class FireblocksIntegrations(Record):
    integrations: tuple[FireblocksIntegration, ...] = Field(max_length=16)

    @model_validator(mode="after")
    def unique(self):
        if len({item.integration_id for item in self.integrations}) != len(self.integrations):
            raise ValueError("Duplicate integration ID")
        return self


@dataclass(frozen=True, repr=False)
class CompiledFireblocksIntegration:
    """One validated Fireblocks integration paired with its pre-built verifier."""

    integration: FireblocksIntegration
    verifier: FireblocksVerifier


@dataclass(frozen=True, repr=False)
class FireblocksConfig:
    """Startup-validated Fireblocks relay integrations indexed by integration ID."""

    integrations: tuple[FireblocksIntegration, ...] = ()
    verifiers: Mapping[str, FireblocksVerifier] = field(default_factory=dict)

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> Optional[FireblocksConfig]:
        source = os.environ if env is None else env
        if "PILOT_FIREBLOCKS_INTEGRATIONS" not in source:
            return None
        return cls.from_raw(source["PILOT_FIREBLOCKS_INTEGRATIONS"].encode())

    @classmethod
    def from_raw(cls, raw_config: bytes) -> FireblocksConfig:
        strict_json(raw_config, limit=65536)
        parsed = FireblocksIntegrations.model_validate_json(raw_config)
        verifiers: dict[str, FireblocksVerifier] = {}
        for item in parsed.integrations:
            verifiers[item.integration_id] = FireblocksVerifier(
                json.dumps(item.jwks).encode(),
                valid_from=item.key_valid_from_ms,
                valid_until=item.key_valid_until_ms,
                max_age_ms=item.max_age_ms,
            )
        return cls(integrations=parsed.integrations, verifiers=verifiers)

    def lookup(self, integration_id: str, tenant_id: str) -> Optional[CompiledFireblocksIntegration]:
        for item in self.integrations:
            if item.integration_id == integration_id and item.binding.scope.tenant_id == tenant_id:
                verifier = self.verifiers.get(item.integration_id)
                if verifier is None:
                    try:
                        verifier = FireblocksVerifier(
                            json.dumps(item.jwks).encode(),
                            valid_from=item.key_valid_from_ms,
                            valid_until=item.key_valid_until_ms,
                            max_age_ms=item.max_age_ms,
                        )
                    except (ValueError, TypeError, KeyError, RecursionError, jwt.PyJWTError) as exc:
                        raise ValueError("Fireblocks verifier unavailable") from exc
                return CompiledFireblocksIntegration(integration=item, verifier=verifier)
        return None


# ---------------------------------------------------------------------------
# Wallet ownership configuration
# ---------------------------------------------------------------------------

_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")


@dataclass(frozen=True, repr=False)
class WalletOwnershipConfig:
    """Startup-validated chain binding and policy for wallet evidence routes."""

    chain_id: int
    registry_address: str
    delegation_recheck_seconds: int = 3600
    siwe_domain: Optional[str] = None

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> WalletOwnershipConfig:
        source = os.environ if env is None else env

        chain_raw = source.get("PILOT_CHAIN_ID", "").strip()
        if not chain_raw:
            raise ValueError("PILOT_CHAIN_ID is required")
        try:
            chain_id = int(chain_raw)
        except ValueError:
            raise ValueError("PILOT_CHAIN_ID must be an integer chain ID") from None
        if chain_id <= 0:
            raise ValueError("PILOT_CHAIN_ID must be positive")

        registry_address = source.get("PILOT_REGISTRY_ADDRESS", "").strip()
        if not _ADDRESS.fullmatch(registry_address):
            raise ValueError("PILOT_REGISTRY_ADDRESS must be a 0x-prefixed 20-byte hex address")

        raw_recheck = source.get("WALLET_OWNERSHIP_DELEGATION_RECHECK_SECONDS")
        if raw_recheck is None or not raw_recheck.strip():
            delegation_recheck_seconds = 3600
        else:
            try:
                delegation_recheck_seconds = int(raw_recheck.strip())
            except ValueError:
                raise ValueError("WALLET_OWNERSHIP_DELEGATION_RECHECK_SECONDS must be an integer") from None
            if delegation_recheck_seconds <= 0:
                raise ValueError("WALLET_OWNERSHIP_DELEGATION_RECHECK_SECONDS must be positive")

        siwe_domain = (source.get("PILOT_SIWE_DOMAIN") or "").strip() or None

        return cls(
            chain_id=chain_id,
            registry_address=registry_address,
            delegation_recheck_seconds=delegation_recheck_seconds,
            siwe_domain=siwe_domain,
        )

    @classmethod
    def optional_from_env(cls, env: Optional[Mapping[str, str]] = None) -> Optional[WalletOwnershipConfig]:
        """Parse wallet/enrollment chain config if any setting is present, else None.

        Allows the API to boot cleanly for routes that do not require wallet
        ownership or enrollment configuration, while failing closed at startup
        on any partial or malformed configuration.
        """
        source = os.environ if env is None else env
        keys = (
            "PILOT_CHAIN_ID",
            "PILOT_REGISTRY_ADDRESS",
            "WALLET_OWNERSHIP_DELEGATION_RECHECK_SECONDS",
            "PILOT_SIWE_DOMAIN",
        )
        if not any((source.get(key) or "").strip() for key in keys):
            return None
        return cls.from_env(source)


def get_wallet_ownership_config(request: Optional[Request] = None) -> WalletOwnershipConfig:
    """Return ``app.state.wallet_ownership_config``, lazily resolving when absent.

    Lifespan validates and installs the configuration before serving. A bare
    app without lifespan (for example a focused test) falls back to
    ``WalletOwnershipConfig.from_env()`` once and caches the result, so valid
    configuration never 503s merely because startup did not run. Invalid
    environment values still raise ``ValueError`` for the route boundary to map
    to its redacted 503.
    """
    state = _request_app_state(request)
    if state is not None:
        config = getattr(state, "wallet_ownership_config", None)
        if isinstance(config, WalletOwnershipConfig):
            return config
    config = WalletOwnershipConfig.from_env()
    if state is not None:
        state.wallet_ownership_config = config
    return config


# ---------------------------------------------------------------------------
# Lazy-caching app.state accessors
# ---------------------------------------------------------------------------


def get_event_config(request: Request) -> Optional[EventConfig]:
    """Return ``app.state.event_config``, lazily constructing and caching it if absent.

    When lifespan has populated ``app.state.event_config`` (or a test explicitly
    sets it, including to ``None``), that value is returned without re-reading
    the environment. When the attribute is absent (e.g. a bare ``FastAPI()``
    app tested without lifespan), ``EventConfig.from_env()`` is constructed
    once and cached on ``app.state.event_config``.
    """
    state = _request_app_state(request)
    if state is None:
        return None
    if _state_has_attr(state, "event_config"):
        config = getattr(state, "event_config", None)
        return config if isinstance(config, EventConfig) else None
    config = EventConfig.from_env()
    state.event_config = config
    return config


def get_fireblocks_config(request: Request) -> Optional[FireblocksConfig]:
    """Return ``app.state.fireblocks_config``, lazily constructing and caching it if absent.

    When lifespan has populated ``app.state.fireblocks_config`` (or a test
    explicitly sets it, including to ``None``), that value is returned without
    re-reading the environment. When the attribute is absent (e.g. a bare
    ``FastAPI()`` app tested without lifespan), ``FireblocksConfig.from_env()``
    is constructed once and cached on ``app.state.fireblocks_config``.
    """
    state = _request_app_state(request)
    if state is None:
        return None
    if _state_has_attr(state, "fireblocks_config"):
        config = getattr(state, "fireblocks_config", None)
        return config if isinstance(config, FireblocksConfig) else None
    config = FireblocksConfig.from_env()
    state.fireblocks_config = config
    return config


DEFAULT_WALLET_RPC_TIMEOUT_SECONDS = 10.0


def wallet_rpc_timeout_seconds(env: Optional[Mapping[str, str]] = None) -> float:
    """Parse ``WALLET_OWNERSHIP_RPC_TIMEOUT_SECONDS`` (default 10s, positive finite float)."""
    source = os.environ if env is None else env
    raw = source.get("WALLET_OWNERSHIP_RPC_TIMEOUT_SECONDS")
    if raw is None or not raw.strip():
        return DEFAULT_WALLET_RPC_TIMEOUT_SECONDS
    value = float(raw.strip())
    if not math.isfinite(value) or value <= 0:
        raise ValueError("WALLET_OWNERSHIP_RPC_TIMEOUT_SECONDS must be a positive finite number")
    return value


def build_wallet_web3(
    env: Optional[Mapping[str, str]] = None,
    *,
    w3_module: Any = None,
) -> Any:
    """Construct an ``AsyncWeb3`` client for wallet ownership RPC, or ``None`` when unset.

    Passes ``request_kwargs={"timeout": wallet_rpc_timeout_seconds(env)}`` to
    ``AsyncHTTPProvider`` so every outbound RPC call has an explicit timeout.
    """
    source = os.environ if env is None else env
    rpc_url = source.get("WALLET_OWNERSHIP_RPC_URL")
    if not rpc_url:
        return None
    timeout = wallet_rpc_timeout_seconds(source)
    if w3_module is None:
        from web3 import AsyncHTTPProvider, AsyncWeb3

        return AsyncWeb3(AsyncHTTPProvider(rpc_url, request_kwargs={"timeout": timeout}))
    return w3_module.AsyncWeb3(w3_module.AsyncHTTPProvider(rpc_url, request_kwargs={"timeout": timeout}))


async def close_wallet_web3(client: Any) -> None:
    """Close a managed ``AsyncWeb3`` client's underlying provider session if present."""
    if client is None:
        return
    provider = getattr(client, "provider", None)
    disconnect = getattr(provider, "disconnect", None)
    if callable(disconnect):
        await disconnect()


def get_wallet_web3(request: Optional[Request] = None) -> Any:
    """Return ``app.state.wallet_web3``, lazily constructing and caching it when absent.

    When lifespan has populated ``app.state.wallet_web3`` (or a test explicitly
    sets it, including to ``None``), that value is returned without re-reading
    the environment. When the attribute is absent (e.g., a bare ``FastAPI()``
    app tested without lifespan), ``build_wallet_web3()`` is constructed once
    and cached on ``app.state.wallet_web3``.
    """
    state = _request_app_state(request)
    if state is None:
        return build_wallet_web3()
    if _state_has_attr(state, "wallet_web3"):
        return getattr(state, "wallet_web3", None)
    client = build_wallet_web3()
    state.wallet_web3 = client
    return client


def get_record_cipher(request: Request, *, detail: str = "Pilot encryption configuration is unavailable") -> Any:
    """Return ``request.app.state.record_cipher`` or fail closed with 503.

    Raises ``HTTPException(503)`` when the cipher has not been installed on
    ``app.state`` (for example, if startup did not populate it or a test
    explicitly clears ``app.state.record_cipher``).
    """
    state = _request_app_state(request)
    cipher = getattr(state, "record_cipher", None) if state is not None else None
    if cipher is None:
        raise HTTPException(status_code=503, detail=detail)
    return cipher


def require_record_cipher(request: Request) -> RecordCipher:
    """Return ``request.app.state.record_cipher`` or raise ``RuntimeError``.

    Used inside helpers that already map ``RuntimeError`` to their route-specific
    redacted 503 detail.
    """
    state = _request_app_state(request)
    cipher = getattr(state, "record_cipher", None) if state is not None else None
    if cipher is None:
        raise RuntimeError("RecordCipher is not configured on app.state")
    return cipher
