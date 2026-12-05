"""Module 3 — storage: SQLite DDL, user_version migrations, repository layer (stdlib sqlite3)."""

from __future__ import annotations

import json
import secrets
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

SCHEMA_VERSION = 1

_SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS projects (
  id          INTEGER PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  config_path TEXT NOT NULL,
  created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoints (
  id            INTEGER PRIMARY KEY,
  project_id    INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  method        TEXT NOT NULL,
  host          TEXT NOT NULL,
  path_template TEXT NOT NULL,
  query_keys    TEXT NOT NULL DEFAULT '',
  content_type  TEXT NOT NULL DEFAULT '',
  hit_count     INTEGER NOT NULL DEFAULT 0,
  first_seen_at TEXT NOT NULL,
  last_seen_at  TEXT NOT NULL,
  UNIQUE(project_id, method, host, path_template, query_keys, content_type)
);

CREATE TABLE IF NOT EXISTS captures (
  id               INTEGER PRIMARY KEY,
  project_id       INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  endpoint_id      INTEGER REFERENCES endpoints(id) ON DELETE SET NULL,
  role_label       TEXT NOT NULL,
  source_file      TEXT NOT NULL,
  method           TEXT NOT NULL,
  url              TEXT NOT NULL,
  host             TEXT NOT NULL,
  path             TEXT NOT NULL,
  query_keys       TEXT NOT NULL DEFAULT '',
  status_code      INTEGER NOT NULL,
  request_headers  TEXT NOT NULL,
  response_headers TEXT NOT NULL,
  response_mime    TEXT NOT NULL DEFAULT '',
  response_body    TEXT,
  imported_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS anomalies (
  id                INTEGER PRIMARY KEY,
  project_id        INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  signature_id      TEXT NOT NULL,
  endpoint_id       INTEGER REFERENCES endpoints(id) ON DELETE SET NULL,
  method            TEXT NOT NULL,
  endpoint_template TEXT NOT NULL,
  role_a            TEXT NOT NULL,
  role_b            TEXT NOT NULL,
  classification    TEXT NOT NULL
    CHECK (classification IN ('informational_observation','structural_anomaly')),
  confidence        TEXT NOT NULL CHECK (confidence IN ('low','medium','high')),
  anomaly_types     TEXT NOT NULL,
  diff_paths        TEXT NOT NULL,
  diff_summary      TEXT NOT NULL,
  redacted_evidence TEXT NOT NULL,
  limitations       TEXT NOT NULL,
  occurrence_count  INTEGER NOT NULL DEFAULT 1,
  first_seen_at     TEXT NOT NULL,
  last_seen_at      TEXT NOT NULL,
  reviewed          INTEGER NOT NULL DEFAULT 0 CHECK (reviewed IN (0,1)),
  reviewed_at       TEXT,
  UNIQUE(project_id, signature_id)
);

CREATE INDEX IF NOT EXISTS idx_captures_role ON captures(project_id, role_label);
CREATE INDEX IF NOT EXISTS idx_anomalies_review ON anomalies(project_id, reviewed);
"""

# Additive, idempotent extensions applied on every connect (schema stays v1:
# new nullable/defaulted columns and new tables only, no data rewrite).
_V1_EXTENSION_COLUMNS = (
    ("captures", "graphql_operation", "TEXT"),
    ("captures", "request_key_paths", "TEXT NOT NULL DEFAULT '[]'"),
)
_V1_EXTENSION_TABLES = """
CREATE TABLE IF NOT EXISTS identifier_sightings (
  id         INTEGER PRIMARY KEY,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL CHECK (kind IN ('marker','email','uuid','token')),
  id_hash    TEXT NOT NULL,
  json_path  TEXT NOT NULL,
  UNIQUE(capture_id, kind, id_hash, json_path)
);

CREATE TABLE IF NOT EXISTS project_keys (
  project_id INTEGER PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
  hmac_key   BLOB NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sightings_hash ON identifier_sightings(project_id, id_hash);
"""

Header = tuple[str, str]


class StorageError(RuntimeError):
    """Raised for schema-version or repository-level problems."""


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _join(keys: tuple[str, ...] | list[str]) -> str:
    return ",".join(sorted(keys))


def _split(value: str) -> tuple[str, ...]:
    return tuple(value.split(",")) if value else ()


@dataclass(frozen=True, slots=True)
class CaptureIn:
    role_label: str
    source_file: str
    method: str
    url: str
    host: str
    path: str
    query_keys: tuple[str, ...]
    status_code: int
    request_headers: tuple[Header, ...]
    response_headers: tuple[Header, ...]
    response_mime: str
    response_body: str | None
    graphql_operation: str | None = field(default=None, kw_only=True)
    request_key_paths: tuple[str, ...] = field(default=(), kw_only=True)


@dataclass(frozen=True, slots=True)
class CaptureRow(CaptureIn):
    id: int
    project_id: int
    endpoint_id: int | None
    imported_at: str


@dataclass(frozen=True, slots=True)
class EndpointRow:
    id: int
    project_id: int
    method: str
    host: str
    path_template: str
    query_keys: tuple[str, ...]
    content_type: str
    hit_count: int
    first_seen_at: str
    last_seen_at: str


@dataclass(frozen=True, slots=True)
class SightingRow:
    """A keyed hash of an identifier seen in a capture's response body (never the value)."""

    capture_id: int
    role_label: str
    status_code: int
    kind: str
    id_hash: str
    json_path: str


@dataclass(frozen=True, slots=True)
class AnomalyIn:
    signature_id: str
    method: str
    endpoint_template: str
    role_a: str
    role_b: str
    classification: str
    confidence: str
    anomaly_types: tuple[str, ...]
    diff_paths: tuple[str, ...]
    diff_summary: str
    redacted_evidence: str
    limitations: str
    endpoint_id: int | None = None


@dataclass(frozen=True, slots=True)
class AnomalyRow:
    id: int
    project_id: int
    signature_id: str
    endpoint_id: int | None
    method: str
    endpoint_template: str
    role_a: str
    role_b: str
    classification: str
    confidence: str
    anomaly_types: tuple[str, ...]
    diff_paths: tuple[str, ...]
    diff_summary: str
    redacted_evidence: str
    limitations: str
    occurrence_count: int
    first_seen_at: str
    last_seen_at: str
    reviewed: bool
    reviewed_at: str | None


def connect(db_path: str | Path) -> sqlite3.Connection:
    """Open (creating if needed) a TrafficDiff DB with FKs on and schema migrated."""
    path = Path(db_path)
    if str(db_path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        migrate(conn)
    except Exception:
        conn.close()
        raise
    return conn


def migrate(conn: sqlite3.Connection) -> None:
    version = conn.execute("PRAGMA user_version;").fetchone()[0]
    if version > SCHEMA_VERSION:
        raise StorageError(f"database schema v{version} is newer than supported v{SCHEMA_VERSION}")
    if version == 0:
        conn.executescript(_SCHEMA_V1 + f"PRAGMA user_version = {SCHEMA_VERSION};")
        conn.execute("PRAGMA foreign_keys = ON;")  # executescript commits; keep FKs explicit
    _ensure_extensions(conn)


def _ensure_extensions(conn: sqlite3.Connection) -> None:
    for table, column, ddl in _V1_EXTENSION_COLUMNS:
        cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        if column not in cols:
            with conn:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
    conn.executescript(_V1_EXTENSION_TABLES)
    conn.execute("PRAGMA foreign_keys = ON;")


def _capture(row: sqlite3.Row) -> CaptureRow:
    return CaptureRow(
        id=row["id"],
        project_id=row["project_id"],
        endpoint_id=row["endpoint_id"],
        role_label=row["role_label"],
        source_file=row["source_file"],
        method=row["method"],
        url=row["url"],
        host=row["host"],
        path=row["path"],
        query_keys=_split(row["query_keys"]),
        status_code=row["status_code"],
        request_headers=tuple((k, v) for k, v in json.loads(row["request_headers"])),
        response_headers=tuple((k, v) for k, v in json.loads(row["response_headers"])),
        response_mime=row["response_mime"],
        response_body=row["response_body"],
        imported_at=row["imported_at"],
        graphql_operation=row["graphql_operation"],
        request_key_paths=tuple(json.loads(row["request_key_paths"] or "[]")),
    )


def _endpoint(row: sqlite3.Row) -> EndpointRow:
    return EndpointRow(
        id=row["id"],
        project_id=row["project_id"],
        method=row["method"],
        host=row["host"],
        path_template=row["path_template"],
        query_keys=_split(row["query_keys"]),
        content_type=row["content_type"],
        hit_count=row["hit_count"],
        first_seen_at=row["first_seen_at"],
        last_seen_at=row["last_seen_at"],
    )


def _anomaly(row: sqlite3.Row) -> AnomalyRow:
    return AnomalyRow(
        id=row["id"],
        project_id=row["project_id"],
        signature_id=row["signature_id"],
        endpoint_id=row["endpoint_id"],
        method=row["method"],
        endpoint_template=row["endpoint_template"],
        role_a=row["role_a"],
        role_b=row["role_b"],
        classification=row["classification"],
        confidence=row["confidence"],
        anomaly_types=tuple(json.loads(row["anomaly_types"])),
        diff_paths=tuple(json.loads(row["diff_paths"])),
        diff_summary=row["diff_summary"],
        redacted_evidence=row["redacted_evidence"],
        limitations=row["limitations"],
        occurrence_count=row["occurrence_count"],
        first_seen_at=row["first_seen_at"],
        last_seen_at=row["last_seen_at"],
        reviewed=bool(row["reviewed"]),
        reviewed_at=row["reviewed_at"],
    )


class Repository:
    """Thin typed data-access layer. Every write runs in its own transaction."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    # --- projects ---------------------------------------------------------
    def create_project(self, name: str, config_path: str, now: str | None = None) -> int:
        try:
            with self.conn:
                cur = self.conn.execute(
                    "INSERT INTO projects (name, config_path, created_at) VALUES (?, ?, ?)",
                    (name, config_path, now or utc_now()),
                )
        except sqlite3.IntegrityError as exc:
            raise StorageError(f"project {name!r} already exists") from exc
        return int(cur.lastrowid or 0)

    def get_project_id(self, name: str) -> int | None:
        row = self.conn.execute("SELECT id FROM projects WHERE name = ?", (name,)).fetchone()
        return None if row is None else int(row["id"])

    def require_project(self, name: str) -> int:
        pid = self.get_project_id(name)
        if pid is None:
            raise StorageError(f"unknown project {name!r}; run `trafficdiff init {name}` first")
        return pid

    # --- endpoints --------------------------------------------------------
    def upsert_endpoint(
        self,
        project_id: int,
        method: str,
        host: str,
        path_template: str,
        query_keys: tuple[str, ...],
        content_type: str,
        now: str | None = None,
    ) -> int:
        ts = now or utc_now()
        with self.conn:
            row = self.conn.execute(
                """
                INSERT INTO endpoints (project_id, method, host, path_template, query_keys,
                                       content_type, hit_count, first_seen_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(project_id, method, host, path_template, query_keys, content_type)
                DO UPDATE SET hit_count = hit_count + 1, last_seen_at = excluded.last_seen_at
                RETURNING id
                """,
                (project_id, method, host, path_template, _join(query_keys), content_type, ts, ts),
            ).fetchone()
        return int(row["id"])

    def list_endpoints(self, project_id: int) -> list[EndpointRow]:
        rows = self.conn.execute(
            "SELECT * FROM endpoints WHERE project_id = ? ORDER BY host, path_template, method, id",
            (project_id,),
        ).fetchall()
        return [_endpoint(r) for r in rows]

    # --- captures ---------------------------------------------------------
    def add_capture(
        self, project_id: int, cap: CaptureIn, endpoint_id: int | None = None, now: str | None = None
    ) -> int:
        with self.conn:
            cur = self.conn.execute(
                """
                INSERT INTO captures (project_id, endpoint_id, role_label, source_file, method, url,
                                      host, path, query_keys, status_code, request_headers,
                                      response_headers, response_mime, response_body, imported_at,
                                      graphql_operation, request_key_paths)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project_id, endpoint_id, cap.role_label, cap.source_file, cap.method, cap.url,
                    cap.host, cap.path, _join(cap.query_keys), cap.status_code,
                    json.dumps([list(h) for h in cap.request_headers]),
                    json.dumps([list(h) for h in cap.response_headers]),
                    cap.response_mime, cap.response_body, now or utc_now(),
                    cap.graphql_operation, json.dumps(list(cap.request_key_paths)),
                ),
            )
        return int(cur.lastrowid or 0)

    def assign_endpoint(self, capture_id: int, endpoint_id: int) -> None:
        with self.conn:
            self.conn.execute("UPDATE captures SET endpoint_id = ? WHERE id = ?", (endpoint_id, capture_id))

    def list_captures(self, project_id: int, role_label: str | None = None) -> list[CaptureRow]:
        sql, args = "SELECT * FROM captures WHERE project_id = ?", [project_id]
        if role_label is not None:
            sql += " AND role_label = ?"
            args.append(role_label)
        rows = self.conn.execute(sql + " ORDER BY id", args).fetchall()
        return [_capture(r) for r in rows]

    # --- identifier sightings (keyed hashes only) ---------------------------
    def identifier_key(self, project_id: int) -> bytes:
        """Per-project random HMAC key for identifier hashing (created on first use)."""
        row = self.conn.execute("SELECT hmac_key FROM project_keys WHERE project_id = ?", (project_id,)).fetchone()
        if row is not None:
            return bytes(row["hmac_key"])
        key = secrets.token_bytes(32)
        with self.conn:
            self.conn.execute("INSERT INTO project_keys (project_id, hmac_key) VALUES (?, ?)", (project_id, key))
        return key

    def add_sightings(
        self, project_id: int, capture_id: int, items: Iterable[tuple[str, str, str]]
    ) -> int:
        """Store (kind, id_hash, json_path) triples for a capture; duplicates are ignored."""
        rows = [(project_id, capture_id, k, h, p) for k, h, p in items]
        if not rows:
            return 0
        with self.conn:
            cur = self.conn.executemany(
                "INSERT OR IGNORE INTO identifier_sightings (project_id, capture_id, kind, id_hash, json_path) "
                "VALUES (?, ?, ?, ?, ?)",
                rows,
            )
        return cur.rowcount

    def list_sightings(self, project_id: int) -> list[SightingRow]:
        rows = self.conn.execute(
            """
            SELECT s.capture_id, c.role_label, c.status_code, s.kind, s.id_hash, s.json_path
            FROM identifier_sightings s JOIN captures c ON c.id = s.capture_id
            WHERE s.project_id = ? ORDER BY s.id
            """,
            (project_id,),
        ).fetchall()
        return [SightingRow(*tuple(r)) for r in rows]

    # --- anomalies --------------------------------------------------------
    def upsert_anomaly(self, project_id: int, a: AnomalyIn, now: str | None = None) -> AnomalyRow:
        """Insert, or on duplicate (project_id, signature_id) bump occurrence_count + last_seen_at."""
        ts = now or utc_now()
        with self.conn:
            row = self.conn.execute(
                """
                INSERT INTO anomalies (project_id, signature_id, endpoint_id, method, endpoint_template,
                                       role_a, role_b, classification, confidence, anomaly_types,
                                       diff_paths, diff_summary, redacted_evidence, limitations,
                                       occurrence_count, first_seen_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(project_id, signature_id) DO UPDATE SET
                  occurrence_count = occurrence_count + 1,
                  last_seen_at = excluded.last_seen_at
                RETURNING *
                """,
                (
                    project_id, a.signature_id, a.endpoint_id, a.method, a.endpoint_template,
                    a.role_a, a.role_b, a.classification, a.confidence,
                    json.dumps(sorted(a.anomaly_types)), json.dumps(sorted(a.diff_paths)),
                    a.diff_summary, a.redacted_evidence, a.limitations, ts, ts,
                ),
            ).fetchone()
        return _anomaly(row)

    def get_anomaly(self, project_id: int, signature_id: str) -> AnomalyRow | None:
        row = self.conn.execute(
            "SELECT * FROM anomalies WHERE project_id = ? AND signature_id = ?",
            (project_id, signature_id),
        ).fetchone()
        return None if row is None else _anomaly(row)

    def list_anomalies(self, project_id: int, include_reviewed: bool = False) -> list[AnomalyRow]:
        sql = "SELECT * FROM anomalies WHERE project_id = ?"
        if not include_reviewed:
            sql += " AND reviewed = 0"
        rows = self.conn.execute(sql + " ORDER BY id", (project_id,)).fetchall()
        return [_anomaly(r) for r in rows]

    def mark_reviewed(self, project_id: int, signature_id: str, now: str | None = None) -> bool:
        with self.conn:
            cur = self.conn.execute(
                "UPDATE anomalies SET reviewed = 1, reviewed_at = ? WHERE project_id = ? AND signature_id = ?",
                (now or utc_now(), project_id, signature_id),
            )
        return cur.rowcount == 1
