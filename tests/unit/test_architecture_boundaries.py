# SPDX-License-Identifier: Apache-2.0
"""CI architectural boundary checks: layering, route SQL isolation, and schema parity."""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from pathlib import Path

from src.storage.database import _SCHEMA_MIGRATIONS
from src.storage.pilot_kinds import ALL_PILOT_RECORD_KINDS

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src"

_RAW_SQL_RE = re.compile(
    r"\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|SET\s+TRANSACTION\s+READ)\b",
    re.IGNORECASE,
)


def _iter_imported_modules(path: Path) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append((node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append((node.lineno, node.module))
    return imports


def test_no_upward_api_imports_from_domain_layers():
    """Domain, auth, storage, and service modules must never import ``src.api``."""
    violations: list[str] = []
    for layer in ("protocol", "storage", "auth", "services", "policy", "sar", "registry", "chain"):
        layer_dir = SRC_ROOT / layer
        if not layer_dir.exists():
            continue
        for path in sorted(layer_dir.rglob("*.py")):
            rel = path.relative_to(REPO_ROOT).as_posix()
            for lineno, mod in _iter_imported_modules(path):
                if mod == "src.api" or mod.startswith("src.api."):
                    violations.append(f"{rel}:{lineno} imports {mod}")
    assert not violations, "Upward imports into src.api detected:\n" + "\n".join(violations)


def test_no_fastapi_imports_in_protocol_storage_or_services():
    """Protocol, storage, policy, and service modules must remain transport-agnostic."""
    violations: list[str] = []
    for layer in ("protocol", "storage", "services", "policy", "sar", "registry", "chain"):
        layer_dir = SRC_ROOT / layer
        if not layer_dir.exists():
            continue
        for path in sorted(layer_dir.rglob("*.py")):
            rel = path.relative_to(REPO_ROOT).as_posix()
            for lineno, mod in _iter_imported_modules(path):
                if mod == "fastapi" or mod.startswith("fastapi."):
                    violations.append(f"{rel}:{lineno} imports {mod}")
    assert not violations, "FastAPI transport leakage detected:\n" + "\n".join(violations)


def test_no_raw_sql_in_api_routes():
    """HTTP route handlers must delegate persistence queries to ``src/storage``."""
    violations: list[str] = []
    routes_dir = SRC_ROOT / "api" / "routes"
    for path in sorted(routes_dir.rglob("*.py")):
        rel = path.relative_to(REPO_ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if _RAW_SQL_RE.search(node.value):
                    violations.append(f"{rel}:{node.lineno} contains raw SQL literal")
    assert not violations, "Direct SQL in API routes detected:\n" + "\n".join(violations)


def test_pilot_record_kinds_registry_matches_latest_sql_check_constraint():
    """Single Python kind registry must stay in exact sync with ``pilot_records_kind_check``."""
    latest_kinds: set[str] | None = None
    check_re = re.compile(
        r"CHECK\s*\(\s*kind\s+IN\s*\(([^)]+)\)\s*\)",
        re.IGNORECASE | re.DOTALL,
    )
    for migration in _SCHEMA_MIGRATIONS:
        if not isinstance(migration, str):
            continue
        for match in check_re.finditer(migration):
            latest_kinds = set(re.findall(r"'([^']+)'", match.group(1)))
    assert latest_kinds is not None, "Could not locate pilot_records kind CHECK constraint in _SCHEMA_MIGRATIONS"
    assert ALL_PILOT_RECORD_KINDS == latest_kinds, (
        f"Drift between src/storage/pilot_kinds.py and SQL pilot_records_kind_check: "
        f"python_only={sorted(ALL_PILOT_RECORD_KINDS - latest_kinds)}, "
        f"sql_only={sorted(latest_kinds - ALL_PILOT_RECORD_KINDS)}"
    )


def test_no_cross_layer_circular_imports():
    """No strongly connected component may span ``src/api`` and any non-API layer, or cycle inside services."""
    files = {p.relative_to(REPO_ROOT).as_posix(): p for p in sorted(SRC_ROOT.rglob("*.py"))}
    mod_to_file: dict[str, str] = {}
    for rel in files:
        mod = rel[:-3].replace("/", ".")
        if mod.endswith(".__init__"):
            mod_to_file[mod[:-9]] = rel
        mod_to_file[mod] = rel

    adj: dict[str, set[str]] = defaultdict(set)
    for rel, path in files.items():
        if rel.endswith(("_pb2.py", "_pb2_grpc.py")):
            continue
        for _, mod in _iter_imported_modules(path):
            if mod in mod_to_file and mod_to_file[mod] != rel:
                adj[rel].add(mod_to_file[mod])

    index_counter = [0]
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    forbidden_sccs: list[list[str]] = []

    def strongconnect(v: str) -> None:
        indices[v] = lowlink[v] = index_counter[0]
        index_counter[0] += 1
        stack.append(v)
        on_stack.add(v)
        for w in sorted(adj[v]):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            scc: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                scc.append(w)
                if w == v:
                    break
            if len(scc) > 1:
                layers = {m.split("/")[1] for m in scc}
                if len(layers) > 1 or "services" in layers or "storage" in layers or "auth" in layers:
                    forbidden_sccs.append(sorted(scc))

    for v in sorted(files):
        if v not in indices:
            strongconnect(v)

    assert not forbidden_sccs, f"Forbidden circular import cluster(s) detected: {forbidden_sccs}"
