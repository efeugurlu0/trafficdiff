"""Schema v5 -> v6 (v1.2): passive fact columns only; idempotent, all-or-nothing, old rows untouched."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from trafficdiff import storage
from trafficdiff.passive.engine import passive_findings
from trafficdiff.storage import SCHEMA_VERSION, CaptureIn, Repository, StorageError, connect

V6 = {"passive_facts", "facts_version"}


def _cols(conn: sqlite3.Connection) -> set[str]:
    return {r[1] for r in conn.execute("PRAGMA table_info(captures)")}


def _v5_db(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A real v1.1 (user_version 5) database with one capture carrying a CORS profile."""
    with monkeypatch.context() as m:
        m.setattr(storage, "migrate_v5_to_v6", lambda conn: None)
        conn = connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 5 and not V6 & _cols(conn)
    conn.execute("INSERT INTO projects (name, config_path, created_at) VALUES ('p', 'c', 't')")
    conn.execute(
        "INSERT INTO captures (project_id, role_label, source_file, method, url, host, path, status_code, "
        "request_headers, response_headers, response_mime, response_body, imported_at, origin) VALUES "
        "(1, 'A', 'a.har', 'GET', 'https://h.example/api/me', 'h.example', '/api/me', 200, ?, ?, "
        "'application/json', '{}', 't', 'capture')",
        ('[["Origin", "https://evil.example"]]',
         '[["Access-Control-Allow-Origin", "https://evil.example"], ["Access-Control-Allow-Credentials", "true"]]'))
    conn.commit()
    conn.close()


def test_v5_to_v6_adds_columns_and_keeps_rows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "t.db"
    _v5_db(db, monkeypatch)
    raw = sqlite3.connect(db)
    before = raw.execute("SELECT id, url, request_headers, response_headers, response_body FROM captures").fetchall()
    raw.close()
    conn = connect(db)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 6 and V6 <= _cols(conn)
    assert [tuple(r) for r in conn.execute(
        "SELECT id, url, request_headers, response_headers, response_body FROM captures")] == before
    (row,) = Repository(conn).list_captures(1)
    assert (row.passive_facts, row.facts_version) == ({}, 0)
    # header-based detectors still work on captures imported before v1.2
    res = passive_findings([row])
    assert [f.finding_type for f in res.findings] == ["cors_misconfig"] and res.captures_without_facts == 1
    conn.close()


def test_v5_to_v6_is_idempotent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "t.db"
    _v5_db(db, monkeypatch)
    conn = connect(db)
    storage.migrate_v5_to_v6(conn)
    conn.execute("PRAGMA user_version = 5")
    storage.migrate(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 6 and V6 <= _cols(conn)
    conn.close()


def test_interrupted_v6_migration_rolls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "t.db"
    _v5_db(db, monkeypatch)
    real = storage._apply_v6

    def crash(conn: sqlite3.Connection) -> None:
        real(conn)
        raise sqlite3.OperationalError("simulated crash")

    monkeypatch.setattr(storage, "_apply_v6", crash)
    with pytest.raises(StorageError, match="v5 -> v6"):
        connect(db)
    raw = sqlite3.connect(db)
    assert raw.execute("PRAGMA user_version").fetchone()[0] == 5 and not V6 & _cols(raw)
    raw.close()
    monkeypatch.setattr(storage, "_apply_v6", real)
    conn = connect(db)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 6
    conn.close()


def test_new_captures_round_trip_facts(tmp_path: Path) -> None:
    conn = connect(tmp_path / "n.db")
    repo = Repository(conn)
    pid = repo.create_project("p", "c")
    facts = {"params": [{"loc": "query", "name": "next", "kind": "abs_url", "rel": "cross_site", "echo": "none",
                         "redirect": True, "fetch": False}]}
    cid = repo.add_capture(pid, CaptureIn("A", "a.har", "GET", "https://h/x?next=1", "h", "/x", ("next",), 200,
                                          (), (), "text/html", "", passive_facts=facts, facts_version=1))
    row = repo.get_capture(pid, cid)
    assert row is not None and row.passive_facts == facts and row.facts_version == 1
    conn.close()
