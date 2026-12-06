"""Module 3 — storage: SQLite DDL, user_version migrations, repository layer (stdlib sqlite3).

Schema history (`PRAGMA user_version`):
- v1: projects, endpoints, captures, anomalies (+ additive Phase 2A columns and
  tables, created idempotently on connect).
- v2: explicit identity model (see `identity.py`): captures gain
  `endpoint_identity`, `concrete_resource_hash`, `status_class` and
  `jwt_metadata`; anomalies gain `review_priority`; the `exchange_identity`
  view names every identity field. `migrate()` upgrades v1 -> v2 in one
  transaction (backfilling existing rows), so a failure leaves the database
  untouched at v1, and running it again is a no-op.
- v3: zero raw IDs at rest. `url`, `path` and URL-bearing headers (Referer,
  Location, Content-Location) hold `{id}` instead of concrete numeric / UUID /
  hex IDs; concrete resources stay distinguishable through
  `concrete_resource_hash`, computed before scrubbing. `migrate_v2_to_v3`
  rewrites existing rows (hashes are backfilled first) in one transaction.
  Every connection runs with `PRAGMA secure_delete = ON`, so rewritten or
  deleted content is zeroed instead of lingering in free pages.
- v4: controlled replay (v0.4). `captures` gain `origin` ('capture' | 'replay')
  and `replay_run_id`; new tables `replay_runs` (mode, roles, non-secret limits,
  counts, stop reason) and `replay_results` (one row per planned request:
  keyed source fingerprint, identity fields, outcome, status, baseline linkage,
  neutral response observation). Existing rows become `origin = 'capture'`, and
  every passive command keeps reading only those unless asked otherwise.
  `migrate_v3_to_v4` runs in one transaction and is idempotent.
- v5: analyst workflow (v1.0). `anomalies.finding_id` (`df_<signature_id>`) and
  `replay_results.finding_id` (`rp_...`, only for results that got a response)
  hold stable evidence-based finding IDs (see `finding_ids.py`); new table
  `finding_reviews` keeps redacted triage notes for every finding and the
  review state of replay findings (`anomalies.reviewed` stays the review state
  of diff findings). `migrate_v4_to_v5` backfills both ID columns in one
  transaction, never rewrites existing evidence, and is idempotent.
- v6: passive signal engine (v1.2). `captures` gain `passive_facts` (value-free
  JSON extracted in memory before Phase A redaction: parameter / cookie / key
  names, value kinds, pattern IDs and JSON paths, never a value) and
  `facts_version` (0 = imported before v1.2, so fact-based detectors skip it).
  `migrate_v5_to_v6` only adds the two defaulted columns, in one transaction,
  and is idempotent; no existing row is rewritten.
- v7: JS bundle miner (v1.3). New table `script_facts`: one row per (project, role,
  host, templated script route) holding value-free facts mined in memory from a
  same-origin script before redaction (templated API paths, secret *pattern IDs*,
  GraphQL operation names, feature-flag names, counts). Scripts stay out of
  `captures` / `endpoints` (capture never records them). `migrate_v6_to_v7` only
  creates the table and its index, in one transaction, and is idempotent.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from trafficdiff.finding_ids import diff_finding_id, replay_finding_id_of
from trafficdiff.identity import (
    IdentityRecord,
    concrete_resource_hash,
    scrub_headers,
    scrub_url,
    status_class,
    template_path,
)

SCHEMA_VERSION = 7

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

# v2: identity model columns (nullable / defaulted, so old rows stay valid before backfill)
_V2_COLUMNS = (
    ("captures", "endpoint_identity", "TEXT"),
    ("captures", "concrete_resource_hash", "TEXT"),
    ("captures", "status_class", "TEXT"),
    ("captures", "jwt_metadata", "TEXT NOT NULL DEFAULT '[]'"),
    ("anomalies", "review_priority", "TEXT"),
)
_V2_OBJECTS = (
    "CREATE INDEX IF NOT EXISTS idx_captures_resource ON captures(project_id, concrete_resource_hash)",
    """
    CREATE VIEW IF NOT EXISTS exchange_identity AS
    SELECT c.id                     AS capture_id,
           c.project_id             AS project_id,
           c.endpoint_identity      AS endpoint_identity,
           c.method                 AS http_method,
           c.graphql_operation      AS operation_identity,
           c.concrete_resource_hash AS concrete_resource_hash,
           c.role_label             AS auth_context,
           c.response_body          AS response_structure,
           c.status_code            AS authorization_outcome,
           c.status_class           AS status_class
    FROM captures c
    """,
)
# v4: controlled replay
_V4_COLUMNS = (
    ("captures", "origin", "TEXT NOT NULL DEFAULT 'capture' CHECK (origin IN ('capture','replay'))"),
    ("captures", "replay_run_id", "INTEGER REFERENCES replay_runs(id) ON DELETE SET NULL"),
)
_V4_TABLES = (
    """
    CREATE TABLE IF NOT EXISTS replay_runs (
      id           INTEGER PRIMARY KEY,
      project_id   INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
      created_at   TEXT NOT NULL,
      mode         TEXT NOT NULL CHECK (mode IN ('dry_run','active')),
      source_role  TEXT NOT NULL,
      target_role  TEXT NOT NULL,
      settings     TEXT NOT NULL,
      planned      INTEGER NOT NULL DEFAULT 0,
      sent         INTEGER NOT NULL DEFAULT 0,
      refused      INTEGER NOT NULL DEFAULT 0,
      errors       INTEGER NOT NULL DEFAULT 0,
      stop_reason  TEXT,
      tool_version TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS replay_results (
      id                     INTEGER PRIMARY KEY,
      run_id                 INTEGER NOT NULL REFERENCES replay_runs(id) ON DELETE CASCADE,
      project_id             INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
      seq                    INTEGER NOT NULL,
      source_fingerprint     TEXT NOT NULL,
      endpoint_identity      TEXT NOT NULL,
      http_method            TEXT NOT NULL,
      operation_identity     TEXT,
      concrete_resource_hash TEXT,
      auth_context           TEXT NOT NULL,
      source_role            TEXT NOT NULL,
      outcome                TEXT NOT NULL,
      reason                 TEXT,
      status_code            INTEGER,
      status_class           TEXT,
      baseline_status        INTEGER,
      baseline_comparison    TEXT NOT NULL DEFAULT '-',
      structure_comparison   TEXT NOT NULL DEFAULT '-',
      response_observation   TEXT,
      review_priority        TEXT CHECK (review_priority IS NULL OR review_priority IN ('R0','R1','R2','R3')),
      response_bytes         INTEGER NOT NULL DEFAULT 0,
      truncated              INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0,1)),
      redirect_hops          INTEGER NOT NULL DEFAULT 0,
      capture_id             INTEGER REFERENCES captures(id) ON DELETE SET NULL,
      baseline_capture_id    INTEGER REFERENCES captures(id) ON DELETE SET NULL,
      UNIQUE(run_id, seq)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_captures_origin ON captures(project_id, origin)",
    "CREATE INDEX IF NOT EXISTS idx_replay_results_run ON replay_results(run_id, seq)",
    "DROP VIEW IF EXISTS exchange_identity",
    """
    CREATE VIEW exchange_identity AS
    SELECT c.id                     AS capture_id,
           c.project_id             AS project_id,
           c.endpoint_identity      AS endpoint_identity,
           c.method                 AS http_method,
           c.graphql_operation      AS operation_identity,
           c.concrete_resource_hash AS concrete_resource_hash,
           c.role_label             AS auth_context,
           c.response_body          AS response_structure,
           c.status_code            AS authorization_outcome,
           c.status_class           AS status_class,
           c.origin                 AS origin
    FROM captures c
    """,
)
# v5: analyst workflow (stable finding IDs, triage notes)
_V5_COLUMNS = (
    ("anomalies", "finding_id", "TEXT"),
    ("replay_results", "finding_id", "TEXT"),
)
_V5_OBJECTS = (
    """
    CREATE TABLE IF NOT EXISTS finding_reviews (
      project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
      finding_id  TEXT NOT NULL,
      reviewed_at TEXT,
      note        TEXT,
      updated_at  TEXT NOT NULL,
      PRIMARY KEY (project_id, finding_id)
    )
    """,
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_anomalies_finding ON anomalies(project_id, finding_id)",
    "CREATE INDEX IF NOT EXISTS idx_replay_results_finding ON replay_results(project_id, finding_id)",
)
# v6: passive signal facts (value-free; see passive/facts.py)
_V6_COLUMNS = (
    ("captures", "passive_facts", "TEXT NOT NULL DEFAULT '{}'"),
    ("captures", "facts_version", "INTEGER NOT NULL DEFAULT 0"),
)
# v7: value-free facts of same-origin scripts (see passive/js_miner.py)
_V7_OBJECTS = (
    """
    CREATE TABLE IF NOT EXISTS script_facts (
      id            INTEGER PRIMARY KEY,
      project_id    INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
      role_label    TEXT NOT NULL,
      host          TEXT NOT NULL,
      script_route  TEXT NOT NULL,
      source        TEXT NOT NULL CHECK (source IN ('import','capture')),
      facts         TEXT NOT NULL DEFAULT '{}',
      facts_version INTEGER NOT NULL DEFAULT 1,
      created_at    TEXT NOT NULL,
      updated_at    TEXT NOT NULL,
      UNIQUE(project_id, role_label, host, script_route)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_script_facts_project ON script_facts(project_id)",
)
REVIEW_PRIORITIES = ("R0", "R1", "R2", "R3")
NOTE_MAX_LEN = 500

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
    # v2 identity model; computed by storage when not given
    endpoint_identity: str | None = field(default=None, kw_only=True)
    concrete_resource_hash: str | None = field(default=None, kw_only=True)
    # structural JWT metadata only (alg, kid presence, claim key names); never token values
    jwt_metadata: tuple[dict[str, Any], ...] = field(default=(), kw_only=True)
    # v4: where the exchange came from; replay rows are hidden from passive commands by default
    origin: str = field(default="capture", kw_only=True)
    replay_run_id: int | None = field(default=None, kw_only=True)
    # v6: value-free passive facts extracted before redaction; facts_version 0 = none extracted
    passive_facts: dict[str, Any] = field(default_factory=dict, kw_only=True)
    facts_version: int = field(default=0, kw_only=True)


@dataclass(frozen=True, slots=True)
class CaptureRow(CaptureIn):
    id: int
    project_id: int
    endpoint_id: int | None
    imported_at: str

    @property
    def status_class(self) -> str:
        return status_class(self.status_code)


@dataclass(frozen=True, slots=True)
class ReplayResultIn:
    """One replay outcome: identity fields and neutral observations only (no URL, header value or body)."""

    seq: int
    source_fingerprint: str
    endpoint_identity: str
    http_method: str
    operation_identity: str | None
    concrete_resource_hash: str | None
    auth_context: str
    source_role: str
    outcome: str
    reason: str | None = None
    status_code: int | None = None
    baseline_status: int | None = None
    baseline_comparison: str = "-"
    structure_comparison: str = "-"
    response_observation: str | None = None
    review_priority: str | None = None
    response_bytes: int = 0
    truncated: bool = False
    redirect_hops: int = 0
    capture_id: int | None = None
    baseline_capture_id: int | None = None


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
class ScriptFactsRow:
    """v7: value-free facts of one same-origin script for one role (never the script body)."""

    id: int
    project_id: int
    role_label: str
    host: str
    script_route: str
    source: str
    facts: dict[str, Any]
    facts_version: int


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
    review_priority: str | None = None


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
    review_priority: str | None = None

    @property
    def finding_id(self) -> str:
        """Stable evidence-based ID (v1.0): `df_<signature_id>`."""
        return diff_finding_id(self.signature_id)


def connect(db_path: str | Path) -> sqlite3.Connection:
    """Open (creating if needed) a TrafficDiff DB with FKs on and schema migrated."""
    path = Path(db_path)
    if str(db_path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA secure_delete = ON;")  # overwritten / deleted content is zeroed on disk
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
        conn.executescript(_SCHEMA_V1 + "PRAGMA user_version = 1;")
        conn.execute("PRAGMA foreign_keys = ON;")  # executescript commits; keep FKs explicit
        version = 1
    _ensure_extensions(conn)
    if version < 2:
        migrate_v1_to_v2(conn)
    if version < 3:
        migrate_v2_to_v3(conn)
    if version < 4:
        migrate_v3_to_v4(conn)
    if version < 5:
        migrate_v4_to_v5(conn)
    # v6 builds on v5: only run it once the database really is at v5
    if conn.execute("PRAGMA user_version;").fetchone()[0] == 5:
        migrate_v5_to_v6(conn)
    if conn.execute("PRAGMA user_version;").fetchone()[0] == 6:
        migrate_v6_to_v7(conn)


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}


def _key_in_tx(conn: sqlite3.Connection, project_id: int) -> bytes:
    """Per-project HMAC key without committing (used inside the migration transaction)."""
    row = conn.execute("SELECT hmac_key FROM project_keys WHERE project_id = ?", (project_id,)).fetchone()
    if row is not None:
        return bytes(row[0])
    key = secrets.token_bytes(32)
    conn.execute("INSERT INTO project_keys (project_id, hmac_key) VALUES (?, ?)", (project_id, key))
    return key


def legacy_priority(classification: str) -> str:
    """Review priority for a v1 finding whose individual changes are no longer known."""
    return "R1" if classification == "structural_anomaly" else "R3"


def migrate_v1_to_v2(conn: sqlite3.Connection) -> None:
    """Upgrade user_version 1 -> 2 atomically: add identity columns, backfill, create the view.

    Idempotent (columns are only added when missing, backfill only touches NULLs)
    and all-or-nothing: any error rolls back to the untouched v1 database.
    """
    previous = conn.isolation_level
    conn.isolation_level = None  # explicit transaction control (DDL included)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            for table, column, ddl in _V2_COLUMNS:
                if column not in _columns(conn, table):
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
            _backfill_v2(conn)
            for stmt in _V2_OBJECTS:
                conn.execute(stmt)
            conn.execute("PRAGMA user_version = 2")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")
    except sqlite3.Error as exc:
        raise StorageError(f"schema migration v1 -> v2 failed ({type(exc).__name__}); database left at v1") from None
    finally:
        conn.isolation_level = previous
        conn.execute("PRAGMA foreign_keys = ON;")


def _in_transaction(conn: sqlite3.Connection, body: Any, target: int, label: str) -> None:
    previous = conn.isolation_level
    conn.isolation_level = None
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            body(conn)
            conn.execute(f"PRAGMA user_version = {target}")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")
    except sqlite3.Error as exc:
        raise StorageError(f"schema migration {label} failed ({type(exc).__name__}); database left unchanged") from None
    finally:
        conn.isolation_level = previous
        conn.execute("PRAGMA foreign_keys = ON;")


def migrate_v2_to_v3(conn: sqlite3.Connection) -> None:
    """Upgrade user_version 2 -> 3: replace raw IDs in stored URLs, paths and URL headers by `{id}`.

    Resource hashes are backfilled from the unscrubbed values first. Idempotent and all-or-nothing.
    """
    _in_transaction(conn, _scrub_v3, 3, "v2 -> v3")


def migrate_v3_to_v4(conn: sqlite3.Connection) -> None:
    """Upgrade user_version 3 -> 4: replay tables and capture origin. Idempotent and all-or-nothing."""
    _in_transaction(conn, _apply_v4, 4, "v3 -> v4")


def _apply_v4(conn: sqlite3.Connection) -> None:
    conn.execute(_V4_TABLES[0])  # replay_runs first: captures.replay_run_id references it
    for table, column, ddl in _V4_COLUMNS:
        if column not in _columns(conn, table):
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
    for stmt in _V4_TABLES[1:]:
        conn.execute(stmt)


def migrate_v4_to_v5(conn: sqlite3.Connection) -> None:
    """Upgrade user_version 4 -> 5: finding IDs + finding_reviews. Idempotent and all-or-nothing."""
    _in_transaction(conn, _apply_v5, 5, "v4 -> v5")


def migrate_v5_to_v6(conn: sqlite3.Connection) -> None:
    """Upgrade user_version 5 -> 6: passive fact columns only. Idempotent and all-or-nothing."""
    _in_transaction(conn, _apply_v6, 6, "v5 -> v6")


def migrate_v6_to_v7(conn: sqlite3.Connection) -> None:
    """Upgrade user_version 6 -> 7: the `script_facts` table only. Idempotent and all-or-nothing."""
    _in_transaction(conn, _apply_v7, 7, "v6 -> v7")


def _apply_v7(conn: sqlite3.Connection) -> None:
    for stmt in _V7_OBJECTS:
        conn.execute(stmt)


def _apply_v6(conn: sqlite3.Connection) -> None:
    for table, column, ddl in _V6_COLUMNS:
        if column not in _columns(conn, table):
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def _apply_v5(conn: sqlite3.Connection) -> None:
    for table, column, ddl in _V5_COLUMNS:
        if column not in _columns(conn, table):
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
    conn.execute(f"UPDATE anomalies SET finding_id = '{diff_finding_id('')}' || signature_id WHERE finding_id IS NULL")
    cur = conn.execute("SELECT * FROM replay_results WHERE finding_id IS NULL")
    names = [d[0] for d in cur.description]
    for values in cur.fetchall():  # works with or without a Row factory
        row = dict(zip(names, tuple(values), strict=True))
        fid = replay_finding_id_of(row)
        if fid is not None:
            conn.execute("UPDATE replay_results SET finding_id = ? WHERE id = ?", (fid, row["id"]))
    for stmt in _V5_OBJECTS:
        conn.execute(stmt)


def _scrub_v3(conn: sqlite3.Connection) -> None:
    _backfill_v2(conn)  # every row gets its resource hash from the raw path before it is scrubbed
    rows = conn.execute("SELECT id, url, path, request_headers, response_headers FROM captures").fetchall()
    for cid, url, path, req, resp in rows:
        new = (scrub_url(url), template_path(path) if path.startswith("/") else path,
               _scrub_header_json(req), _scrub_header_json(resp))
        if new != (url, path, req, resp):
            conn.execute("UPDATE captures SET url = ?, path = ?, request_headers = ?, response_headers = ? "
                         "WHERE id = ?", (*new, cid))


def _scrub_header_json(text: str) -> str:
    headers = tuple((n, v) for n, v in json.loads(text or "[]"))
    scrubbed = scrub_headers(headers)
    return text if scrubbed == headers else json.dumps([list(h) for h in scrubbed])


def _backfill_v2(conn: sqlite3.Connection) -> None:
    rows = conn.execute(
        "SELECT id, project_id, host, path, url, status_code, graphql_operation FROM captures "
        "WHERE endpoint_identity IS NULL OR concrete_resource_hash IS NULL OR status_class IS NULL"
    ).fetchall()
    keys: dict[int, bytes] = {}
    for cid, pid, host, path, url, status, op in rows:
        if pid not in keys:
            keys[pid] = _key_in_tx(conn, pid)
        conn.execute(
            "UPDATE captures SET endpoint_identity = COALESCE(endpoint_identity, ?), "
            "concrete_resource_hash = COALESCE(concrete_resource_hash, ?), "
            "status_class = COALESCE(status_class, ?) WHERE id = ?",
            (template_path(path), concrete_resource_hash(keys[pid], host, path, url, op),
             status_class(status), cid),
        )
    for aid, cls in conn.execute("SELECT id, classification FROM anomalies WHERE review_priority IS NULL").fetchall():
        conn.execute("UPDATE anomalies SET review_priority = ? WHERE id = ?", (legacy_priority(cls), aid))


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
        endpoint_identity=row["endpoint_identity"],
        concrete_resource_hash=row["concrete_resource_hash"],
        jwt_metadata=tuple(json.loads(row["jwt_metadata"] or "[]")),
        origin=row["origin"],
        replay_run_id=row["replay_run_id"],
        passive_facts=_facts(row),
        facts_version=int(row["facts_version"] or 0) if "facts_version" in row.keys() else 0,
    )


def _dump_facts(facts: dict[str, Any]) -> str:
    return json.dumps(facts, sort_keys=True, separators=(",", ":"))


def _load_facts(text: str | None) -> dict[str, Any]:
    try:
        data = json.loads(text or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _facts(row: sqlite3.Row) -> dict[str, Any]:
    if "passive_facts" not in row.keys():
        return {}
    try:
        data = json.loads(row["passive_facts"] or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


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
        review_priority=row["review_priority"],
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
        resource = cap.concrete_resource_hash or concrete_resource_hash(
            self.identifier_key(project_id), cap.host, cap.path, cap.url, cap.graphql_operation)
        with self.conn:
            cur = self.conn.execute(
                """
                INSERT INTO captures (project_id, endpoint_id, role_label, source_file, method, url,
                                      host, path, query_keys, status_code, request_headers,
                                      response_headers, response_mime, response_body, imported_at,
                                      graphql_operation, request_key_paths, endpoint_identity,
                                      concrete_resource_hash, status_class, jwt_metadata, origin,
                                      replay_run_id, passive_facts, facts_version)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project_id, endpoint_id, cap.role_label, cap.source_file, cap.method, scrub_url(cap.url),
                    cap.host, template_path(cap.path) if cap.path.startswith("/") else cap.path,
                    _join(cap.query_keys), cap.status_code,
                    json.dumps([list(h) for h in scrub_headers(cap.request_headers)]),
                    json.dumps([list(h) for h in scrub_headers(cap.response_headers)]),
                    cap.response_mime, cap.response_body, now or utc_now(),
                    cap.graphql_operation, json.dumps(list(cap.request_key_paths)),
                    cap.endpoint_identity or template_path(cap.path), resource,
                    status_class(cap.status_code), json.dumps(list(cap.jwt_metadata), sort_keys=True),
                    cap.origin, cap.replay_run_id,
                    json.dumps(cap.passive_facts, sort_keys=True, separators=(",", ":")), cap.facts_version,
                ),
            )
        return int(cur.lastrowid or 0)

    def assign_endpoint(self, capture_id: int, endpoint_id: int) -> None:
        with self.conn:
            self.conn.execute("UPDATE captures SET endpoint_id = ? WHERE id = ?", (endpoint_id, capture_id))

    def list_roles(self, project_id: int, include_replay: bool = False) -> list[str]:
        """Every auth context (role label) with captures, sorted (replay rows only when asked)."""
        origin = "" if include_replay else " AND origin = 'capture'"
        rows = self.conn.execute(
            f"SELECT DISTINCT role_label FROM captures WHERE project_id = ?{origin} ORDER BY role_label",
            (project_id,),
        ).fetchall()
        return [r[0] for r in rows]

    def list_identities(self, project_id: int) -> list[IdentityRecord]:
        rows = self.conn.execute(
            "SELECT * FROM exchange_identity WHERE project_id = ? AND origin = 'capture' ORDER BY capture_id",
            (project_id,)
        ).fetchall()
        return [IdentityRecord(r["endpoint_identity"], r["http_method"], r["operation_identity"],
                               r["concrete_resource_hash"], r["auth_context"], r["response_structure"],
                               r["authorization_outcome"]) for r in rows]

    def list_captures(
        self, project_id: int, role_label: str | None = None, include_replay: bool = False
    ) -> list[CaptureRow]:
        """Captured exchanges by id. With `include_replay`, replay rows come first (latest run first),
        so "first capture per endpoint per role" picks the replayed response for that role."""
        sql, args = "SELECT * FROM captures WHERE project_id = ?", [project_id]
        if role_label is not None:
            sql += " AND role_label = ?"
            args.append(role_label)
        if include_replay:
            order = " ORDER BY (origin = 'replay') DESC, replay_run_id DESC, id"
        else:
            sql += " AND origin = 'capture'"
            order = " ORDER BY id"
        rows = self.conn.execute(sql + order, args).fetchall()
        return [_capture(r) for r in rows]

    # --- identifier sightings (keyed hashes only) ---------------------------
    # --- script facts (v7) ---------------------------------------------------
    def upsert_script_facts(
        self, project_id: int, role_label: str, host: str, script_route: str, source: str,
        facts: dict[str, Any], facts_version: int,
        merge: Any = None, now: str | None = None,
    ) -> int:
        """Insert or merge (`merge(old, new) -> facts`, default: replace) one script's facts."""
        ts = now or utc_now()
        with self.conn:
            row = self.conn.execute(
                "SELECT id, facts FROM script_facts WHERE project_id = ? AND role_label = ? AND host = ? "
                "AND script_route = ?", (project_id, role_label, host, script_route)).fetchone()
            if row is None:
                cur = self.conn.execute(
                    "INSERT INTO script_facts (project_id, role_label, host, script_route, source, facts, "
                    "facts_version, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (project_id, role_label, host, script_route, source, _dump_facts(facts), facts_version, ts, ts))
                return int(cur.lastrowid or 0)
            old = _load_facts(row["facts"])
            merged = merge(old, facts) if merge is not None else facts
            self.conn.execute(
                "UPDATE script_facts SET facts = ?, facts_version = ?, source = ?, updated_at = ? WHERE id = ?",
                (_dump_facts(merged), facts_version, source, ts, row["id"]))
            return int(row["id"])

    def list_script_facts(self, project_id: int) -> list[ScriptFactsRow]:
        rows = self.conn.execute(
            "SELECT * FROM script_facts WHERE project_id = ? ORDER BY host, script_route, role_label, id",
            (project_id,)).fetchall()
        return [ScriptFactsRow(r["id"], r["project_id"], r["role_label"], r["host"], r["script_route"],
                               r["source"], _load_facts(r["facts"]), int(r["facts_version"])) for r in rows]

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
            WHERE s.project_id = ? AND c.origin = 'capture' ORDER BY s.id
            """,
            (project_id,),
        ).fetchall()
        return [SightingRow(*tuple(r)) for r in rows]

    # --- replay (v4) ------------------------------------------------------
    def create_replay_run(self, project_id: int, mode: str, source_role: str, target_role: str,
                          settings: dict[str, Any], tool_version: str, now: str | None = None) -> int:
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO replay_runs (project_id, created_at, mode, source_role, target_role, settings, "
                "tool_version) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (project_id, now or utc_now(), mode, source_role, target_role,
                 json.dumps(settings, sort_keys=True), tool_version),
            )
        return int(cur.lastrowid or 0)

    def finish_replay_run(self, run_id: int, planned: int, sent: int, refused: int, errors: int,
                          stop_reason: str | None) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE replay_runs SET planned = ?, sent = ?, refused = ?, errors = ?, stop_reason = ? WHERE id = ?",
                (planned, sent, refused, errors, stop_reason, run_id),
            )

    def add_replay_result(self, run_id: int, project_id: int, r: ReplayResultIn) -> int:
        with self.conn:
            cur = self.conn.execute(
                """
                INSERT INTO replay_results (run_id, project_id, seq, source_fingerprint, endpoint_identity,
                    http_method, operation_identity, concrete_resource_hash, auth_context, source_role, outcome,
                    reason, status_code, status_class, baseline_status, baseline_comparison, structure_comparison,
                    response_observation, review_priority, response_bytes, truncated, redirect_hops, capture_id,
                    baseline_capture_id, finding_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (run_id, project_id, r.seq, r.source_fingerprint, r.endpoint_identity, r.http_method,
                 r.operation_identity, r.concrete_resource_hash, r.auth_context, r.source_role, r.outcome,
                 r.reason, r.status_code, status_class(r.status_code) if r.status_code is not None else None,
                 r.baseline_status, r.baseline_comparison, r.structure_comparison, r.response_observation,
                 r.review_priority, r.response_bytes, int(r.truncated), r.redirect_hops, r.capture_id,
                 r.baseline_capture_id, replay_finding_id_of({
                     "http_method": r.http_method, "endpoint_identity": r.endpoint_identity,
                     "operation_identity": r.operation_identity, "concrete_resource_hash": r.concrete_resource_hash,
                     "source_role": r.source_role, "auth_context": r.auth_context, "status_code": r.status_code,
                     "baseline_status": r.baseline_status, "baseline_comparison": r.baseline_comparison,
                     "structure_comparison": r.structure_comparison,
                     "response_observation": r.response_observation, "review_priority": r.review_priority})),
            )
        return int(cur.lastrowid or 0)

    def find_baseline_capture(self, project_id: int, role: str, method: str, resource_hash: str | None) -> int | None:
        """Earliest stored (non-replay) capture of the same concrete resource and method for a role."""
        if resource_hash is None:
            return None
        row = self.conn.execute(
            "SELECT id FROM captures WHERE project_id = ? AND role_label = ? AND method = ? AND "
            "concrete_resource_hash = ? AND origin = 'capture' ORDER BY id LIMIT 1",
            (project_id, role, method, resource_hash),
        ).fetchone()
        return None if row is None else int(row["id"])

    def list_replay_runs(self, project_id: int) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM replay_runs WHERE project_id = ? ORDER BY id", (project_id,))
        return [{**dict(r), "settings": json.loads(r["settings"])} for r in rows.fetchall()]

    def list_replay_results(self, project_id: int, run_id: int | None = None) -> list[dict[str, Any]]:
        sql, args = "SELECT * FROM replay_results WHERE project_id = ?", [project_id]
        if run_id is not None:
            sql += " AND run_id = ?"
            args.append(run_id)
        rows = self.conn.execute(sql + " ORDER BY run_id, seq", args).fetchall()
        # v0.4 output shape: the v5 finding_id column is exposed through list_replay_findings only
        return [{**{k: r[k] for k in r.keys() if k != "finding_id"}, "truncated": bool(r["truncated"])}
                for r in rows]

    def list_replay_findings(self, project_id: int) -> list[dict[str, Any]]:
        """Replay results that are findings (got a response), latest run first, with `finding_id`."""
        rows = self.conn.execute(
            "SELECT * FROM replay_results WHERE project_id = ? AND finding_id IS NOT NULL "
            "ORDER BY run_id DESC, seq", (project_id,)).fetchall()
        return [{**dict(r), "truncated": bool(r["truncated"])} for r in rows]

    def get_capture(self, project_id: int, capture_id: int) -> CaptureRow | None:
        row = self.conn.execute("SELECT * FROM captures WHERE project_id = ? AND id = ?",
                                (project_id, capture_id)).fetchone()
        return None if row is None else _capture(row)

    def role_counts(self, project_id: int, origin: str = "capture") -> dict[str, int]:
        rows = self.conn.execute(
            "SELECT role_label, COUNT(*) AS n FROM captures WHERE project_id = ? AND origin = ? "
            "GROUP BY role_label ORDER BY role_label", (project_id, origin)).fetchall()
        return {r["role_label"]: int(r["n"]) for r in rows}

    # --- finding reviews (v5) -----------------------------------------------
    def list_finding_reviews(self, project_id: int) -> dict[str, tuple[str | None, str | None]]:
        """finding_id -> (reviewed_at, note)."""
        rows = self.conn.execute("SELECT finding_id, reviewed_at, note FROM finding_reviews WHERE project_id = ?",
                                 (project_id,)).fetchall()
        return {r["finding_id"]: (r["reviewed_at"], r["note"]) for r in rows}

    def apply_reviews(self, project_id: int, changes: Iterable[tuple[str, bool, str | None]],
                      now: str | None = None) -> None:
        """Apply (finding_id, mark_reviewed, note) changes in ONE transaction (all or nothing).

        `note` None keeps the stored note. Already reviewed findings keep their
        first `reviewed_at`. Notes must already be redacted by the caller.
        """
        ts = now or utc_now()
        with self.conn:
            for fid, mark, note in changes:
                if note is not None and len(note) > NOTE_MAX_LEN:
                    raise StorageError("review note too long")
                if fid.startswith("df_") and mark:
                    self.conn.execute(
                        "UPDATE anomalies SET reviewed = 1, reviewed_at = COALESCE(reviewed_at, ?) "
                        "WHERE project_id = ? AND finding_id = ? AND reviewed = 0", (ts, project_id, fid))
                if fid.startswith("df_") and note is None:
                    continue  # diff review state lives in anomalies; nothing else to record
                reviewed_at = ts if (mark and fid.startswith(("rp_", "ps_"))) else None
                self.conn.execute(
                    """
                    INSERT INTO finding_reviews (project_id, finding_id, reviewed_at, note, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(project_id, finding_id) DO UPDATE SET
                      reviewed_at = COALESCE(finding_reviews.reviewed_at, excluded.reviewed_at),
                      note = COALESCE(excluded.note, finding_reviews.note),
                      updated_at = excluded.updated_at
                    """,
                    (project_id, fid, reviewed_at, note, ts),
                )

    # --- anomalies --------------------------------------------------------
    def upsert_anomaly(self, project_id: int, a: AnomalyIn, now: str | None = None) -> AnomalyRow:
        """Insert, or on duplicate (project_id, signature_id) bump occurrence_count + last_seen_at.

        `review_priority` is deterministic for a signature, so a repeat refreshes it
        (picks up config changes such as the sensitive field list).
        """
        ts = now or utc_now()
        priority = a.review_priority or legacy_priority(a.classification)
        if priority not in REVIEW_PRIORITIES:
            raise StorageError(f"invalid review priority {priority!r}")
        with self.conn:
            row = self.conn.execute(
                """
                INSERT INTO anomalies (project_id, signature_id, endpoint_id, method, endpoint_template,
                                       role_a, role_b, classification, confidence, anomaly_types,
                                       diff_paths, diff_summary, redacted_evidence, limitations,
                                       occurrence_count, first_seen_at, last_seen_at, review_priority,
                                       finding_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                ON CONFLICT(project_id, signature_id) DO UPDATE SET
                  occurrence_count = occurrence_count + 1,
                  last_seen_at = excluded.last_seen_at,
                  review_priority = excluded.review_priority
                RETURNING *
                """,
                (
                    project_id, a.signature_id, a.endpoint_id, a.method, a.endpoint_template,
                    a.role_a, a.role_b, a.classification, a.confidence,
                    json.dumps(sorted(a.anomaly_types)), json.dumps(sorted(a.diff_paths)),
                    a.diff_summary, a.redacted_evidence, a.limitations, ts, ts, priority,
                    diff_finding_id(a.signature_id),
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
