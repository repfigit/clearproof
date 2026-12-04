"""
Health endpoint.

GET /health  — Process liveness only; no dependency readiness checks.

The process-local ``/metrics`` counters only counted legacy 16-signal proof and
credential calls and were removed with the retired legacy profile.
"""

import time

from fastapi import APIRouter
from pydantic import BaseModel

from src.version import VERSION

router = APIRouter(tags=["health"])


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------


class HealthResponse(BaseModel):
    status: str
    version: str
    timestamp: int


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/health", response_model=HealthResponse, summary="Health check")
async def health():
    """Process liveness only. Does not inspect database, trust, artifacts or external services."""
    return HealthResponse(
        status="ok",
        version=VERSION,
        timestamp=int(time.time()),
    )
