"""Schema v4 (controlled replay): fresh, upgrade, repeat, interrupted, unsupported; origin isolation."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from trafficdiff import storage
from trafficdiff.storage import (
    SCHEMA_VERSION,
    CaptureIn,
    ReplayResultIn,
    Repository,
    StorageError,
    connect,
)

TABLES = {"replay_runs", "replay_results"}


def _v3_db(path: Path) -> None:
    """A real v0.3.1 (user_version 3) database with one capture."""
    raw = sqlite3.connect(path)
    raw.executescript(storage._SCHEMA_V1 + "PRAGMA user_version = 1;")
    storage._ensure_extensions(raw)
    storage.migrate_v1_to_v2(raw)
    storage.migrate_v2_to_v3(raw)
    raw.execute("INSERT INTO projects (name, config_path, created_at) VALUES ('p', 'c', 't')")
    raw.execute(
        "INSERT INTO captures (project_id, role_label, source_file, method, url, host, path, status_code, "
        "request_headers, response_headers, imported_at, endpoint_identity, status_class) VALUES "
        "(1, 'A', 'f.har', 'GET', 'https://h.com/u/{id}', 'h.com', '/u/{id}', 200, '[]', '[]', 't', '/u/{id}', '2xx')"
    )
    raw.commit()
    assert raw.execute("PRAGMA user_version").fetchone()[0] == 3
    raw.close()


def _tables(conn: sqlite3.Connection) -> set[str]:
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _cols(conn: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}


def test_fresh_database_is_v4(tmp_path: Path) -> None:
    conn = connect(tmp_path / "t.db")
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 6
    assert TABLES <= _tables(conn) and {"origin", "replay_run_id"} <= _cols(conn, "captures")
    assert "origin" in {r[1] for r in conn.execute("PRAGMA table_info(exchange_identity)")}
    conn.close()


def test_upgrade_from_v3_preserves_data(tmp_path: Path) -> None:
    db = tmp_path / "t.db"
    _v3_db(db)
    conn = connect(db)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 6
    repo = Repository(conn)
    (cap,) = repo.list_captures(1)
    assert cap.origin == "capture" and cap.url == "https://h.com/u/{id}" and cap.replay_run_id is None
    assert repo.list_roles(1) == ["A"] and len(repo.list_identities(1)) == 1
    conn.close()


def test_upgrade_chain_from_v1(tmp_path: Path) -> None:
    db = tmp_path / "t.db"
    raw = sqlite3.connect(db)
    raw.executescript(storage._SCHEMA_V1 + "PRAGMA user_version = 1;")
    raw.close()
    conn = connect(db)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 6 and TABLES <= _tables(conn)
    conn.close()


def test_repeated_migration_is_a_no_op(tmp_path: Path) -> None:
    db = tmp_path / "t.db"
    _v3_db(db)
    connect(db).close()
    conn = connect(db)
    storage.migrate_v3_to_v4(conn)  # explicit re-run on an already migrated database
    conn.execute("PRAGMA user_version = 3")
    storage.migrate(conn)  # replays v3 -> v4 over existing objects
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 6
    assert len(Repository(conn).list_captures(1)) == 1
    conn.close()


def test_interrupted_migration_rolls_back_and_recovers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "t.db"
    _v3_db(db)
    real = storage._apply_v4

    def crash(conn: sqlite3.Connection) -> None:
        real(conn)  # all DDL applied inside the transaction ...
        raise sqlite3.OperationalError("simulated crash")  # ... then the process "dies"

    monkeypatch.setattr(storage, "_apply_v4", crash)
    with pytest.raises(StorageError, match="v3 -> v4"):
        connect(db)
    raw = sqlite3.connect(db)
    assert raw.execute("PRAGMA user_version").fetchone()[0] == 3
    assert not TABLES & _tables(raw) and "origin" not in _cols(raw, "captures")
    assert raw.execute("SELECT count(*) FROM captures").fetchone()[0] == 1
    raw.close()
    monkeypatch.setattr(storage, "_apply_v4", real)
    conn = connect(db)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 6 and len(Repository(conn).list_captures(1)) == 1
    conn.close()


def test_newer_schema_refused(tmp_path: Path) -> None:
    db = tmp_path / "t.db"
    raw = sqlite3.connect(db)
    raw.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    raw.close()
    with pytest.raises(StorageError, match="newer than supported"):
        connect(db)


def _cap(role: str, origin: str = "capture", run: int | None = None, status: int = 200) -> CaptureIn:
    return CaptureIn(role_label=role, source_file="f", method="GET", url="https://h.com/a", host="h.com", path="/a",
                     query_keys=(), status_code=status, request_headers=(), response_headers=(),
                     response_mime="application/json", response_body="{}", origin=origin, replay_run_id=run)


def test_replay_rows_hidden_from_passive_reads(tmp_path: Path) -> None:
    conn = connect(tmp_path / "t.db")
    repo = Repository(conn)
    pid = repo.create_project("p", "c")
    repo.add_capture(pid, _cap("A"))
    run = repo.create_replay_run(pid, "active", "A", "B", {"rate": 1.0}, "0.4.0")
    rid = repo.add_capture(pid, _cap("B", "replay", run, 403))
    assert repo.list_roles(pid) == ["A"] and repo.list_roles(pid, include_replay=True) == ["A", "B"]
    assert [c.role_label for c in repo.list_captures(pid)] == ["A"]
    assert repo.list_captures(pid, "B", include_replay=True)[0].id == rid
    assert len(repo.list_identities(pid)) == 1
    repo.add_replay_result(run, pid, ReplayResultIn(seq=1, source_fingerprint="f" * 32, endpoint_identity="/a",
                                                    http_method="GET", operation_identity=None,
                                                    concrete_resource_hash=None, auth_context="B", source_role="A",
                                                    outcome="sent", status_code=403, capture_id=rid))
    repo.finish_replay_run(run, 1, 1, 0, 0, None)
    (r,) = repo.list_replay_results(pid)
    assert r["status_class"] == "4xx" and r["truncated"] is False
    assert repo.list_replay_runs(pid)[0]["settings"] == {"rate": 1.0}
    with pytest.raises(sqlite3.IntegrityError):
        repo.add_capture(pid, _cap("B", "bogus"))
    conn.close()


def test_replay_capture_scrubbed_like_imports(tmp_path: Path) -> None:
    conn = connect(tmp_path / "t.db")
    repo = Repository(conn)
    pid = repo.create_project("p", "c")
    cap = CaptureIn(role_label="B", source_file="replay:1", method="GET", url="https://h.com/u/987654?id=55",
                    host="h.com", path="/u/987654", query_keys=("id",), status_code=200, request_headers=(),
                    response_headers=(("Location", "https://h.com/u/987654"),), response_mime="", response_body=None,
                    origin="replay")
    repo.add_capture(pid, cap)
    raw = conn.execute("SELECT url, path, response_headers FROM captures").fetchone()
    assert "987654" not in "".join(raw) and "55" not in raw[0]
    conn.close()
