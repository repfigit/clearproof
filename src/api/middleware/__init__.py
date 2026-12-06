"""Middleware modules for authentication and rate limiting."""

from src.api.middleware.auth import JWTAuthDependency, verify_jwt_token
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.middleware.rate_limit import (
    PrincipalRateLimiter,
    RateLimiter,
    parse_trusted_proxies,
    trusted_client_ip,
)

__all__ = [
    "JWTAuthDependency",
    "PrincipalRateLimiter",
    "RateLimiter",
    "TenantPrincipalDependency",
    "parse_trusted_proxies",
    "trusted_client_ip",
    "verify_jwt_token",
]
