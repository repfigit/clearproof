"""
Durable storage layer for the ZK Travel Rule Compliance Bridge.

PostgreSQL-backed persistence for the current pilot profile. The tables
created by the retired legacy 16-signal profile (``credentials``, ``proofs``,
``nullifiers``, sanctions roots, legacy audit entries) stay in the migration
history so existing databases keep their positional migration record.

All operations are async. Connection pooling via psycopg.

Configuration via environment variables:
  DATABASE_URL  — PostgreSQL connection string (required)
  DB_POOL_MIN   — Minimum pool size (default: 2)
  DB_POOL_MAX   — Maximum pool size (default: 10)
"""

from __future__ import annotations

from src.storage.database import Database

__all__ = ["Database"]
