import sqlite3
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from trafficdiff.storage import (
    SCHEMA_VERSION,
    AnomalyIn,
    CaptureIn,
    Repository,
    StorageError,
    connect,
)


@pytest.fixture
def repo(tmp_path: Path) -> Iterator[Repository]:
    conn = connect(tmp_path / "db" / "trafficdiff.db")
    yield Repository(conn)
    conn.close()


def _capture(role: str = "A", body: str | None = '{"id": 1}') -> CaptureIn:
    return CaptureIn(
        role_label=role,
        source_file="a.har",
        method="GET",
        url="https://api.target.com/api/users/1?b=1&a=2",
        host="api.target.com",
        path="/api/users/1",
        query_keys=("b", "a"),
        status_code=200,
        request_headers=(("Authorization", "[REDACTED]"),),
        response_headers=(("Set-Cookie", "[COOKIE]"), ("Set-Cookie", "[COOKIE]")),
        response_mime="application/json",
        response_body=body,
    )


def _anomaly(sig: str = "abcd1234abcd1234", **kw: object) -> AnomalyIn:
    base = AnomalyIn(
        signature_id=sig,
        method="GET",
        endpoint_template="/api/users/{id}",
        role_a="A",
        role_b="B",
        classification="structural_anomaly",
        confidence="medium",
        anomaly_types=("schema_diff",),
        diff_paths=("$.email", "$.name"),
        diff_summary="B lacks keys",
        redacted_evidence="{}",
        limitations="passive only",
    )
    return replace(base, **kw)  # type: ignore[arg-type]


# --- schema / pragmas -------------------------------------------------------

def test_pragmas_and_tables(repo: Repository) -> None:
    c = repo.conn
    assert c.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 4
    assert c.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"projects", "captures", "endpoints", "anomalies"} <= tables
    assert "schema_version" not in tables


def test_reopen_is_idempotent(tmp_path: Path) -> None:
    db = tmp_path / "t.db"
    first = connect(db)
    Repository(first).create_project("p", "config.yaml")
    first.close()
    second = connect(db)
    assert Repository(second).get_project_id("p") is not None
    assert second.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    second.close()


def test_newer_schema_rejected(tmp_path: Path) -> None:
    db = tmp_path / "t.db"
    raw = sqlite3.connect(db)
    raw.execute("PRAGMA user_version = 99")
    raw.close()
    with pytest.raises(StorageError):
        connect(db)


# --- projects / captures / endpoints ---------------------------------------

def test_projects(repo: Repository) -> None:
    pid = repo.create_project("p", "config.yaml")
    assert repo.require_project("p") == pid
    with pytest.raises(StorageError):
        repo.create_project("p", "config.yaml")
    with pytest.raises(StorageError):
        repo.require_project("missing")


def test_capture_roundtrip_and_role_filter(repo: Repository) -> None:
    pid = repo.create_project("p", "config.yaml")
    repo.add_capture(pid, _capture("A"))
    repo.add_capture(pid, _capture("B", body=None))
    a_rows = repo.list_captures(pid, "A")
    assert len(a_rows) == 1 and len(repo.list_captures(pid)) == 2
    a = a_rows[0]
    assert a.query_keys == ("a", "b")
    assert a.response_headers == (("Set-Cookie", "[COOKIE]"), ("Set-Cookie", "[COOKIE]"))
    assert a.response_body == '{"id": 1}'
    assert repo.list_captures(pid, "B")[0].response_body is None


def test_endpoint_upsert_dedups(repo: Repository) -> None:
    pid = repo.create_project("p", "config.yaml")
    args = (pid, "GET", "api.target.com", "/api/users/{id}", ("b", "a"), "application/json")
    e1 = repo.upsert_endpoint(*args, now="2026-01-01T00:00:00+00:00")
    e2 = repo.upsert_endpoint(*args, now="2026-01-02T00:00:00+00:00")
    assert e1 == e2
    (ep,) = repo.list_endpoints(pid)
    assert ep.hit_count == 2 and ep.query_keys == ("a", "b")
    assert ep.first_seen_at.startswith("2026-01-01") and ep.last_seen_at.startswith("2026-01-02")
    cid = repo.add_capture(pid, _capture())
    repo.assign_endpoint(cid, e1)
    assert repo.list_captures(pid)[0].endpoint_id == e1


# --- dedup upsert / review state -------------------------------------------

def test_anomaly_upsert_increments_not_inserts(repo: Repository) -> None:
    pid = repo.create_project("p", "config.yaml")
    first = repo.upsert_anomaly(pid, _anomaly(), now="2026-01-01T00:00:00+00:00")
    second = repo.upsert_anomaly(pid, _anomaly(diff_summary="changed"), now="2026-01-03T00:00:00+00:00")
    assert first.id == second.id
    assert (first.occurrence_count, second.occurrence_count) == (1, 2)
    assert second.first_seen_at.startswith("2026-01-01") and second.last_seen_at.startswith("2026-01-03")
    assert second.diff_summary == "B lacks keys"  # upsert only bumps count/last_seen
    assert repo.conn.execute("SELECT COUNT(*) FROM anomalies").fetchone()[0] == 1


def test_same_signature_allowed_across_projects(repo: Repository) -> None:
    p1 = repo.create_project("p1", "config.yaml")
    p2 = repo.create_project("p2", "config.yaml")
    repo.upsert_anomaly(p1, _anomaly())
    repo.upsert_anomaly(p2, _anomaly())
    assert repo.conn.execute("SELECT COUNT(*) FROM anomalies").fetchone()[0] == 2


def test_review_state(repo: Repository) -> None:
    pid = repo.create_project("p", "config.yaml")
    repo.upsert_anomaly(pid, _anomaly("s1"))
    repo.upsert_anomaly(pid, _anomaly("s2"))
    assert repo.mark_reviewed(pid, "s1", now="2026-01-05T00:00:00+00:00")
    assert not repo.mark_reviewed(pid, "nope")
    assert [a.signature_id for a in repo.list_anomalies(pid)] == ["s2"]
    reviewed = repo.get_anomaly(pid, "s1")
    assert reviewed is not None and reviewed.reviewed and reviewed.reviewed_at
    assert len(repo.list_anomalies(pid, include_reviewed=True)) == 2


# --- security-critical / integrity -----------------------------------------

def test_confirmed_vulnerability_classification_rejected(repo: Repository) -> None:
    pid = repo.create_project("p", "config.yaml")
    with pytest.raises(sqlite3.IntegrityError):
        repo.upsert_anomaly(pid, _anomaly(classification="confirmed vulnerability"))
    with pytest.raises(sqlite3.IntegrityError):
        repo.upsert_anomaly(pid, _anomaly(confidence="certain"))


def test_foreign_keys_enforced(repo: Repository) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        repo.add_capture(999, _capture())
