"""Schema v6 -> v7 (v1.3): `script_facts` table only; idempotent, all-or-nothing, old rows untouched."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from trafficdiff import storage
from trafficdiff.storage import SCHEMA_VERSION, Repository, StorageError, connect


def _tables(conn: sqlite3.Connection) -> set[str]:
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def _v6_db(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with monkeypatch.context() as m:
        m.setattr(storage, "migrate_v6_to_v7", lambda conn: None)
        conn = connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 6 and "script_facts" not in _tables(conn)
    conn.execute("INSERT INTO projects (name, config_path, created_at) VALUES ('p', 'c', 't')")
    conn.execute(
        "INSERT INTO captures (project_id, role_label, source_file, method, url, host, path, status_code, "
        "request_headers, response_headers, response_mime, response_body, imported_at, origin) VALUES "
        "(1, 'A', 'a.har', 'GET', 'https://h.example/api/me', 'h.example', '/api/me', 200, '[]', '[]', "
        "'application/json', '{}', 't', 'capture')")
    conn.commit()
    conn.close()


def test_v6_to_v7_adds_table_and_keeps_rows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "t.db"
    _v6_db(db, monkeypatch)
    raw = sqlite3.connect(db)
    before = raw.execute("SELECT * FROM captures").fetchall()
    raw.close()
    conn = connect(db)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 7
    assert "script_facts" in _tables(conn)
    assert [tuple(r) for r in conn.execute("SELECT * FROM captures")] == before
    assert Repository(conn).list_script_facts(1) == []
    conn.close()


def test_v6_to_v7_is_idempotent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "t.db"
    _v6_db(db, monkeypatch)
    conn = connect(db)
    Repository(conn).upsert_script_facts(1, "A", "h.example", "/app.js", "import", {"endpoints": []}, 1)
    storage.migrate_v6_to_v7(conn)
    conn.execute("PRAGMA user_version = 6")
    storage.migrate(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 7
    assert len(Repository(conn).list_script_facts(1)) == 1
    conn.close()


def test_interrupted_v7_migration_rolls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "t.db"
    _v6_db(db, monkeypatch)
    real = storage._apply_v7

    def crash(conn: sqlite3.Connection) -> None:
        real(conn)
        raise sqlite3.OperationalError("simulated crash")

    monkeypatch.setattr(storage, "_apply_v7", crash)
    with pytest.raises(StorageError, match="v6 -> v7"):
        connect(db)
    raw = sqlite3.connect(db)
    assert raw.execute("PRAGMA user_version").fetchone()[0] == 6 and "script_facts" not in _tables(raw)
    raw.close()
    monkeypatch.setattr(storage, "_apply_v7", real)
    conn = connect(db)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 7
    conn.close()


def test_upsert_merges_and_round_trips(tmp_path: Path) -> None:
    conn = connect(tmp_path / "n.db")
    repo = Repository(conn)
    pid = repo.create_project("p", "c")

    def union(old: dict, new: dict) -> dict:
        return {"endpoints": sorted(set(old.get("endpoints", [])) | set(new.get("endpoints", [])))}

    a = repo.upsert_script_facts(pid, "A", "h", "/app.js", "import", {"endpoints": ["/api/x"]}, 1, merge=union)
    b = repo.upsert_script_facts(pid, "A", "h", "/app.js", "capture", {"endpoints": ["/api/y"]}, 1, merge=union)
    repo.upsert_script_facts(pid, "B", "h", "/app.js", "capture", {"endpoints": ["/api/z"]}, 1, merge=union)
    assert a == b
    rows = repo.list_script_facts(pid)
    assert [(r.role_label, r.source, r.facts) for r in rows] == [
        ("A", "capture", {"endpoints": ["/api/x", "/api/y"]}), ("B", "capture", {"endpoints": ["/api/z"]})]


def test_newer_schema_is_refused(tmp_path: Path) -> None:
    db = tmp_path / "t.db"
    connect(db).close()
    raw = sqlite3.connect(db)
    raw.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    raw.commit()
    raw.close()
    with pytest.raises(StorageError, match="newer"):
        connect(db)
