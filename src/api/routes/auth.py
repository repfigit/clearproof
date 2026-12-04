"""
SIWE (Sign In With Ethereum) authentication routes.

GET  /auth/nonce  — Generate a random nonce for SIWE message construction.
POST /auth/verify — Verify a signed SIWE message and return a session token.
"""

import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from src.api.config import get_siwe_auth
from src.api.middleware.rate_limit import auth_nonce_limiter, auth_verify_limiter
from src.auth.siwe_auth import SIWEAuth

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])

# H-8 + H-10: rate limit SIWE nonce and verify endpoints (config-driven)
_nonce_limiter = auth_nonce_limiter
_verify_limiter = auth_verify_limiter


def _get_siwe(request: Optional[Request] = None) -> SIWEAuth:
    return get_siwe_auth(request)


# ---------------------------------------------------------------------------
# Request / Response models
# ---------------------------------------------------------------------------


class NonceResponse(BaseModel):
    nonce: str = Field(..., description="Random nonce to include in the SIWE message")


class VerifyRequest(BaseModel):
    message: str = Field(..., max_length=4096, description="The full EIP-4361 SIWE message string")
    signature: str = Field(..., max_length=200, description="Ethereum signature of the message (0x-prefixed hex)")


class VerifyResponse(BaseModel):
    session_token: str = Field(..., description="Bearer token for subsequent API calls")
    address: str = Field(..., description="Verified Ethereum address")
    chain_id: int = Field(..., description="Chain ID from the SIWE message")
    expires_at: str = Field(..., description="ISO-8601 session expiry timestamp")


class LogoutResponse(BaseModel):
    revoked: bool = Field(..., description="True when an active session token was found and deleted")


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/nonce", response_model=NonceResponse, summary="Generate SIWE nonce")
async def get_nonce(request: Request, _rl: None = Depends(_nonce_limiter)):
    """Generate a random nonce for constructing a SIWE message.

    The nonce is valid for 5 minutes and can only be used once.
    """
    siwe = _get_siwe(request)
    nonce = await siwe.generate_nonce()
    return NonceResponse(nonce=nonce)


@router.post("/verify", response_model=VerifyResponse, summary="Verify SIWE signature")
async def verify_signature(body: VerifyRequest, request: Request, _rl: None = Depends(_verify_limiter)):
    """Verify a signed SIWE message and issue a session token.

    The client must:
    1. Request a nonce via GET /auth/nonce
    2. Build an EIP-4361 message including that nonce
    3. Sign the message with their Ethereum wallet
    4. Submit the message + signature here

    On success, returns a session token usable as a Bearer token.
    """
    siwe = _get_siwe(request)
    try:
        session = await siwe.verify(body.message, body.signature)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc))

    return VerifyResponse(
        session_token=session["session_token"],
        address=session["address"],
        chain_id=session["chain_id"],
        expires_at=session["expires_at"],
    )


@router.post("/logout", response_model=LogoutResponse, summary="Revoke active SIWE session")
async def logout(request: Request, response: Response, _rl: None = Depends(_verify_limiter)):
    """Delete the caller's active SIWE Bearer session token immediately."""
    response.headers["Cache-Control"] = "no-store"
    auth_header = request.headers.get("authorization", "")
    scheme, _, token = auth_header.partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="Bearer session token required")
    siwe = _get_siwe(request)
    revoked = await siwe.revoke_session(token)
    return LogoutResponse(revoked=revoked)
