"""v0.3 identity model and the SQLite user_version 1 -> 2 migration."""

import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest

from trafficdiff import storage
from trafficdiff.identity import (
    concrete_resource_hash,
    graphql_variables,
    resource_identity,
    status_class,
    template_path,
)
from trafficdiff.storage import (
    SCHEMA_VERSION,
    AnomalyIn,
    CaptureIn,
    Repository,
    StorageError,
    connect,
    migrate_v1_to_v2,
)

KEY = b"k" * 32


def _cap(path: str = "/api/invoices/101", role: str = "admin", status: int = 200, **kw: object) -> CaptureIn:
    base = CaptureIn(
        role_label=role, source_file="f.har", method="GET", url=f"https://api.target.com{path}",
        host="api.target.com", path=path, query_keys=(), status_code=status, request_headers=(),
        response_headers=(), response_mime="application/json", response_body='{"id": 1}',
    )
    return replace(base, **kw)  # type: ignore[arg-type]


def _anomaly(sig: str, classification: str = "structural_anomaly") -> AnomalyIn:
    return AnomalyIn(
        signature_id=sig, method="GET", endpoint_template="api.target.com/api/x", role_a="A", role_b="B",
        classification=classification, confidence="medium", anomaly_types=("key_presence",),
        diff_paths=("$.a",), diff_summary="key_presence at $.a", redacted_evidence="{}", limitations="l",
    )


def _v1_db(path: Path, with_phase2a_columns: bool = False) -> None:
    raw = sqlite3.connect(path)
    raw.executescript(storage._SCHEMA_V1 + "PRAGMA user_version = 1;")
    if with_phase2a_columns:
        raw.execute("ALTER TABLE captures ADD COLUMN graphql_operation TEXT")
        raw.execute("ALTER TABLE captures ADD COLUMN request_key_paths TEXT NOT NULL DEFAULT '[]'")
    raw.execute("INSERT INTO projects (name, config_path, created_at) VALUES ('p', 'c', 't')")
    for i, (path, status) in enumerate((("/api/invoices/101", 200), ("/api/invoices/202", 403), ("/", 200))):
        raw.execute(
            "INSERT INTO captures (project_id, role_label, source_file, method, url, host, path, status_code, "
            "request_headers, response_headers, response_body, imported_at) "
            "VALUES (1, ?, 'f', 'GET', ?, 'api.target.com', ?, ?, '[]', '[]', ?, 't')",
            ("A" if i % 2 == 0 else "B", f"https://api.target.com{path}", path, status, '{"k": null}'),
        )
    for sig, cls in (("s1", "structural_anomaly"), ("s2", "informational_observation")):
        raw.execute(
            "INSERT INTO anomalies (project_id, signature_id, method, endpoint_template, role_a, role_b, "
            "classification, confidence, anomaly_types, diff_paths, diff_summary, redacted_evidence, limitations, "
            "first_seen_at, last_seen_at) VALUES (1, ?, 'GET', 'e', 'A', 'B', ?, 'low', '[]', '[]', 's', 'e', 'l', "
            "'t', 't')", (sig, cls),
        )
    raw.commit()
    raw.close()


# --- identity primitives -------------------------------------------------------------------

def test_template_and_status_class() -> None:
    assert template_path("/api/invoices/101") == "/api/invoices/{id}"
    assert status_class(204) == "2xx" and status_class(403) == "4xx" and status_class(500) == "5xx"


def test_concrete_resources_are_distinguishable_without_raw_ids() -> None:
    h101 = concrete_resource_hash(KEY, "api.target.com", "/api/invoices/101", "https://api.target.com/api/invoices/101")
    h202 = concrete_resource_hash(KEY, "api.target.com", "/api/invoices/202", "https://api.target.com/api/invoices/202")
    assert h101 != h202 and len(h101) == 32
    assert "101" not in h101 or h101.count("101") <= 1  # opaque hex, not the id
    assert h101 == concrete_resource_hash(KEY, "API.target.com", "/api/invoices/101",
                                          "https://api.target.com/api/invoices/101")


def test_resource_hash_is_keyed_per_project() -> None:
    args = ("api.target.com", "/api/invoices/101", "https://api.target.com/api/invoices/101")
    assert concrete_resource_hash(KEY, *args) != concrete_resource_hash(b"x" * 32, *args)


def test_resource_identity_query_order_variables_and_operation() -> None:
    u1 = resource_identity("h", "/q", "https://h/q?b=2&a=1")
    assert u1 == resource_identity("h", "/q", "https://h/q?a=1&b=2")
    assert u1 != resource_identity("h", "/q", "https://h/q?a=1&b=3")
    gql = resource_identity("h", "/graphql", "https://h/graphql", "GetInvoice", {"id": 1})
    assert gql != resource_identity("h", "/graphql", "https://h/graphql", "GetInvoice", {"id": 2})
    assert gql != resource_identity("h", "/graphql", "https://h/graphql", "ListInvoices", {"id": 1})


def test_resource_identity_survives_bad_inputs() -> None:
    assert resource_identity("h", "", "http://[bad") == resource_identity("h", "/", "")
    assert '"v"' not in resource_identity("h", "/", "", None, {1, 2})  # unserializable variables dropped


def test_graphql_variables() -> None:
    assert graphql_variables('{"query": "q", "variables": {"id": 7}}') == {"id": 7}
    assert graphql_variables("[1]") is None and graphql_variables("nope") is None and graphql_variables(None) is None


# --- fresh databases --------------------------------------------------------------------------

def test_fresh_database_is_current_with_identity_view(tmp_path: Path) -> None:
    conn = connect(tmp_path / "t.db")
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 3
    cols = {r[1] for r in conn.execute("PRAGMA table_info(captures)")}
    assert {"endpoint_identity", "concrete_resource_hash", "status_class", "jwt_metadata"} <= cols
    views = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='view'")}
    assert "exchange_identity" in views
    conn.close()


def test_add_capture_records_full_identity(tmp_path: Path) -> None:
    conn = connect(tmp_path / "t.db")
    repo = Repository(conn)
    pid = repo.create_project("p", "c")
    repo.add_capture(pid, _cap("/api/invoices/101", "admin"))
    repo.add_capture(pid, _cap("/api/invoices/202", "member", 403))
    repo.add_capture(pid, _cap("/graphql", "guest", graphql_operation="GetInvoice",
                               concrete_resource_hash="f" * 32))
    a, b, g = repo.list_identities(pid)
    assert (a.endpoint_identity, a.http_method, a.auth_context, a.authorization_outcome, a.status_class) == (
        "/api/invoices/{id}", "GET", "admin", 200, "2xx")
    assert b.endpoint_identity == a.endpoint_identity and b.concrete_resource_hash != a.concrete_resource_hash
    assert b.status_class == "4xx" and a.operation_identity is None
    assert g.operation_identity == "GetInvoice" and g.concrete_resource_hash == "f" * 32
    assert a.response_structure == '{"id": 1}'
    assert repo.list_roles(pid) == ["admin", "guest", "member"]
    (row, *_) = repo.list_captures(pid, "admin")
    assert row.status_class == "2xx" and row.concrete_resource_hash == a.concrete_resource_hash
    conn.close()


def test_same_concrete_resource_shares_hash_across_roles(tmp_path: Path) -> None:
    conn = connect(tmp_path / "t.db")
    repo = Repository(conn)
    pid = repo.create_project("p", "c")
    repo.add_capture(pid, _cap("/api/invoices/101", "admin"))
    repo.add_capture(pid, _cap("/api/invoices/101", "guest", 403))
    a, g = repo.list_identities(pid)
    assert a.concrete_resource_hash == g.concrete_resource_hash
    conn.close()


def test_invalid_review_priority_rejected(tmp_path: Path) -> None:
    conn = connect(tmp_path / "t.db")
    repo = Repository(conn)
    pid = repo.create_project("p", "c")
    with pytest.raises(StorageError):
        repo.upsert_anomaly(pid, replace(_anomaly("x"), review_priority="P1"))
    row = repo.upsert_anomaly(pid, _anomaly("y"))
    assert row.review_priority == "R1"  # default from classification
    again = repo.upsert_anomaly(pid, replace(_anomaly("y"), review_priority="R0"))
    assert again.review_priority == "R0" and again.occurrence_count == 2
    conn.close()


# --- v1 -> v2 migration -------------------------------------------------------------------------

@pytest.mark.parametrize("phase2a", [False, True])
def test_v1_database_upgrades_without_data_loss(tmp_path: Path, phase2a: bool) -> None:
    db = tmp_path / "v1.db"
    _v1_db(db, with_phase2a_columns=phase2a)
    conn = connect(db)
    repo = Repository(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    caps = repo.list_captures(1)
    # v3 scrub: concrete IDs leave url/path; the resource hashes (taken first) keep them apart
    assert [c.path for c in caps] == ["/api/invoices/{id}", "/api/invoices/{id}", "/"]
    assert [c.url for c in caps][0] == "https://api.target.com/api/invoices/{id}"
    assert [c.response_body for c in caps] == ['{"k": null}'] * 3  # null kept, not dropped
    assert [c.endpoint_identity for c in caps] == ["/api/invoices/{id}", "/api/invoices/{id}", "/"]
    assert len({c.concrete_resource_hash for c in caps}) == 3
    assert [i.status_class for i in repo.list_identities(1)] == ["2xx", "4xx", "2xx"]
    rows = {r.signature_id: r for r in repo.list_anomalies(1, include_reviewed=True)}
    assert rows["s1"].review_priority == "R1" and rows["s2"].review_priority == "R3"
    conn.close()


def test_backfilled_hash_matches_new_import_of_same_resource(tmp_path: Path) -> None:
    db = tmp_path / "v1.db"
    _v1_db(db)
    conn = connect(db)
    repo = Repository(conn)
    old = repo.list_captures(1)[0]
    repo.add_capture(1, _cap("/api/invoices/101", "C"))
    new = repo.list_captures(1, "C")[0]
    assert old.concrete_resource_hash == new.concrete_resource_hash
    conn.close()


def test_migration_is_idempotent(tmp_path: Path) -> None:
    db = tmp_path / "v1.db"
    _v1_db(db)
    first = connect(db)
    hashes = [c.concrete_resource_hash for c in Repository(first).list_captures(1)]
    migrate_v1_to_v2(first)  # running again changes nothing
    assert [c.concrete_resource_hash for c in Repository(first).list_captures(1)] == hashes
    first.close()
    second = connect(db)
    assert [c.concrete_resource_hash for c in Repository(second).list_captures(1)] == hashes
    assert second.execute("SELECT count(*) FROM captures").fetchone()[0] == 3
    second.close()


def test_failed_migration_rolls_back_to_v1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "v1.db"
    _v1_db(db)

    def boom(_conn: sqlite3.Connection) -> None:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(storage, "_backfill_v2", boom)
    with pytest.raises(StorageError, match="left at v1"):
        connect(db)
    raw = sqlite3.connect(db)
    assert raw.execute("PRAGMA user_version").fetchone()[0] == 1
    assert "endpoint_identity" not in {r[1] for r in raw.execute("PRAGMA table_info(captures)")}
    assert raw.execute("SELECT count(*) FROM captures").fetchone()[0] == 3
    raw.close()
    monkeypatch.undo()
    conn = connect(db)  # a later run completes the upgrade
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    conn.close()


def test_unexpected_error_in_migration_also_rolls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "v1.db"
    _v1_db(db)
    monkeypatch.setattr(storage, "_backfill_v2", lambda _c: (_ for _ in ()).throw(RuntimeError("bug")))
    with pytest.raises(RuntimeError):
        connect(db)
    raw = sqlite3.connect(db)
    assert raw.execute("PRAGMA user_version").fetchone()[0] == 1
    raw.close()


def test_newer_schema_still_rejected(tmp_path: Path) -> None:
    db = tmp_path / "v3.db"
    raw = sqlite3.connect(db)
    raw.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    raw.close()
    with pytest.raises(StorageError, match="newer"):
        connect(db)
