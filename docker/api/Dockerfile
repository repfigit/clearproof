# SPDX-License-Identifier: Apache-2.0
# Lightweight FastAPI + worker runtime image for the live two-VASP + Vault demo stack.
# DEVELOPMENT ONLY — uses development configuration; never ship with dev secrets.

# Pinned by digest; dependabot (docker ecosystem) proposes updates.
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d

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

# The runtime user cannot traverse root's home to follow uv's interpreter symlink.
ENV UV_PYTHON_INSTALL_DIR=/opt/uv-python
RUN uv sync --frozen --no-dev --python 3.12 \
    && useradd --system --uid 10001 clearproof \
    && chown -R clearproof:clearproof /app

USER clearproof
# Fail the build if the final user cannot launch the service interpreter or load the ASGI app.
RUN .venv/bin/uvicorn --version && .venv/bin/python -c "from src.api.main import app"
EXPOSE 8000

HEALTHCHECK --interval=5s --timeout=3s --retries=12 \
    CMD curl -fsS http://127.0.0.1:8000/health || exit 1

CMD [".venv/bin/uvicorn", "src.api.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
