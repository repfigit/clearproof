# SPDX-License-Identifier: Apache-2.0
# Lightweight FastAPI + worker runtime image for the live two-VASP + Vault demo stack.
# DEVELOPMENT ONLY — uses development configuration; never ship with dev secrets.

# Pinned by digest; dependabot (docker ecosystem) proposes updates.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_NO_CACHE=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir uv==0.6.14

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src/ ./src/
COPY specs/ ./specs/

RUN uv sync --frozen --no-dev --python 3.12 \
    && useradd --system --uid 10001 clearproof \
    && chown -R clearproof:clearproof /app

USER clearproof
EXPOSE 8000

HEALTHCHECK --interval=5s --timeout=3s --retries=12 \
    CMD curl -fsS http://127.0.0.1:8000/health || exit 1

CMD [".venv/bin/uvicorn", "src.api.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
