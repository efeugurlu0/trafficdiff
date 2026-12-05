"""v1.0 stable finding IDs and the schema v4 -> v5 migration (idempotent, all-or-nothing, data-preserving)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest

from trafficdiff import storage
from trafficdiff.dedup import compute_signature
from trafficdiff.finding_ids import (
    diff_finding_id,
    normalize_finding_ref,
    replay_finding_id,
    replay_finding_id_of,
)
from trafficdiff.storage import AnomalyIn, ReplayResultIn, Repository, StorageError, connect

EVIDENCE: dict[str, Any] = {
    "http_method": "GET", "endpoint_identity": "/api/users/{id}", "operation_identity": None,
    "concrete_resource_hash": "ab" * 16, "source_role": "A", "auth_context": "B", "status_code": 200,
    "baseline_status": 200, "baseline_comparison": "same_status_review", "structure_comparison": "same",
    "response_observation": "json_resource_response",
}


def _anomaly(sig: str, priority: str = "R1") -> AnomalyIn:
    return AnomalyIn(signature_id=sig, method="GET", endpoint_template="h.com/a/{id}", role_a="A", role_b="B",
                     classification="structural_anomaly", confidence="medium", anomaly_types=("key_presence",),
                     diff_paths=("$.x",), diff_summary="key_presence at $.x", redacted_evidence="{}",
                     limitations="l", review_priority=priority)


# --- ID properties ------------------------------------------------------------------------------

def test_diff_id_is_the_signature_and_ignores_mutable_attributes(tmp_path: Path) -> None:
    sig = compute_signature("GET", "h.com/a/{id}", ["$.x"], ["key_presence"])
    conn = connect(tmp_path / "t.db")
    repo = Repository(conn)
    pid = repo.create_project("p", "c")
    first = repo.upsert_anomaly(pid, _anomaly(sig, "R1"))
    again = repo.upsert_anomaly(pid, _anomaly(sig, "R3"))      # priority changes on a repeat run
    assert first.finding_id == again.finding_id == diff_finding_id(sig) == f"df_{sig}"
    repo.apply_reviews(pid, [(first.finding_id, True, "note")])
    conn.close()
    conn = connect(tmp_path / "t.db")                             # restart
    row = Repository(conn).get_anomaly(pid, sig)
    assert row is not None and row.reviewed and row.finding_id == f"df_{sig}"
    stored = conn.execute("SELECT finding_id FROM anomalies").fetchone()[0]
    assert stored == f"df_{sig}"
    conn.close()


def test_replay_id_depends_only_on_evidence() -> None:
    base = replay_finding_id(**EVIDENCE)
    assert base.startswith("rp_") and len(base) == 19
    assert replay_finding_id(**{**EVIDENCE, "http_method": "get"}) == base
    row = {**EVIDENCE, "review_priority": "R1", "run_id": 1, "seq": 4, "id": 9, "outcome": "sent"}
    assert replay_finding_id_of(row) == base
    assert replay_finding_id_of({**row, "review_priority": "R3", "run_id": 7, "seq": 1, "id": 1}) == base
    for key, value in (("status_code", 403), ("concrete_resource_hash", "cd" * 16), ("auth_context", "C"),
                       ("structure_comparison", "diverged"), ("response_observation", "soft_404"),
                       ("baseline_status", 404), ("operation_identity", "Op"), ("source_role", "Z")):
        assert replay_finding_id(**{**EVIDENCE, key: value}) != base, key


def test_unanswered_replay_results_are_not_findings() -> None:
    assert replay_finding_id_of({**EVIDENCE, "status_code": None, "review_priority": None}) is None
    assert replay_finding_id_of({**EVIDENCE, "review_priority": None}) is None


def test_collision_resistance() -> None:
    diff_ids = {diff_finding_id(compute_signature("GET", f"h.com/p{i % 97}/{{id}}", [f"$.k{i}"], ["key_presence"]))
                for i in range(10_000)}
    replay_ids = {replay_finding_id(**{**EVIDENCE, "concrete_resource_hash": f"{i:032x}"}) for i in range(10_000)}
    assert len(diff_ids) == 10_000 and len(replay_ids) == 10_000 and not diff_ids & replay_ids


def test_normalize_finding_ref() -> None:
    sig = "0123456789abcdef"
    assert normalize_finding_ref(sig) == f"df_{sig}"
    assert normalize_finding_ref(f"DF_{sig.upper()}") == f"df_{sig}"
    assert normalize_finding_ref(f"rp_{sig}") == f"rp_{sig}"
    for bad in ("", "df_123", "xx_0123456789abcdef", "0123", f"rp_{sig}0", "df_0123456789abcdeg"):
        assert normalize_finding_ref(bad) is None, bad


# --- schema v4 -> v5 ------------------------------------------------------------------------------

def _v4_db(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A real v0.4 (user_version 4) database with findings, a replay run and review state."""
    with monkeypatch.context() as m:
        m.setattr(storage, "migrate_v4_to_v5", lambda conn: None)
        conn = connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 4
    assert "finding_id" not in {r[1] for r in conn.execute("PRAGMA table_info(anomalies)")}
    conn.execute("INSERT INTO projects (name, config_path, created_at) VALUES ('p', 'c', 't')")
    for sig, reviewed in (("1111111111111111", 1), ("2222222222222222", 0)):
        conn.execute(
            "INSERT INTO anomalies (project_id, signature_id, method, endpoint_template, role_a, role_b, "
            "classification, confidence, anomaly_types, diff_paths, diff_summary, redacted_evidence, limitations, "
            "first_seen_at, last_seen_at, reviewed, reviewed_at, review_priority) VALUES (1, ?, 'GET', 'h/a', 'A', "
            "'B', 'structural_anomaly', 'high', '[\"key_presence\"]', '[\"$.x\"]', 's', '{\"e\":1}', 'l', 't', 't', "
            "?, ?, 'R1')", (sig, reviewed, "t" if reviewed else None))
    conn.execute("INSERT INTO replay_runs (project_id, created_at, mode, source_role, target_role, settings, "
                 "tool_version) VALUES (1, 't', 'active', 'A', 'B', '{}', '0.4.0')")
    cols = ", ".join(EVIDENCE)
    for seq, status, prio in ((1, 200, "R1"), (2, None, None), (3, 200, "R1")):
        conn.execute(f"INSERT INTO replay_results (run_id, project_id, seq, source_fingerprint, outcome, review_priority, "
                     f"{cols}) VALUES (1, 1, ?, 'fp', 'sent', ?, {', '.join('?' * len(EVIDENCE))})",
                     (seq, prio, *{**EVIDENCE, "status_code": status}.values()))
    conn.commit()
    conn.close()


def _snapshot(conn: sqlite3.Connection) -> tuple[Any, ...]:
    return (tuple(map(tuple, conn.execute("SELECT signature_id, reviewed, reviewed_at, redacted_evidence, "
                                          "review_priority FROM anomalies ORDER BY id"))),
            tuple(map(tuple, conn.execute("SELECT seq, status_code, outcome FROM replay_results ORDER BY seq"))))


def test_v4_to_v5_backfills_ids_and_preserves_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "t.db"
    _v4_db(db, monkeypatch)
    raw = sqlite3.connect(db)
    before = _snapshot(raw)
    raw.close()
    conn = connect(db)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 5
    assert _snapshot(conn) == before
    ids = conn.execute("SELECT signature_id, finding_id FROM anomalies").fetchall()
    assert all(fid == f"df_{sig}" for sig, fid in ids)
    expected = replay_finding_id(**EVIDENCE)
    rows = conn.execute("SELECT seq, finding_id FROM replay_results ORDER BY seq").fetchall()
    assert [tuple(r) for r in rows] == [(1, expected), (2, None), (3, expected)]
    # new rows written after the upgrade get the same ID for the same evidence
    repo = Repository(conn)
    repo.add_replay_result(1, 1, ReplayResultIn(seq=4, source_fingerprint="fp", outcome="sent", review_priority="R2",
                                                **EVIDENCE))
    assert {r["finding_id"] for r in repo.list_replay_findings(1)} == {expected}
    assert repo.get_anomaly(1, "1111111111111111").reviewed  # type: ignore[union-attr]
    conn.close()


def test_v4_to_v5_is_idempotent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "t.db"
    _v4_db(db, monkeypatch)
    conn = connect(db)
    first = conn.execute("SELECT finding_id FROM anomalies UNION ALL SELECT finding_id FROM replay_results").fetchall()
    storage.migrate_v4_to_v5(conn)                 # explicit re-run on a migrated database
    conn.execute("PRAGMA user_version = 4")
    storage.migrate(conn)                          # replays v4 -> v5 over existing objects
    again = conn.execute("SELECT finding_id FROM anomalies UNION ALL SELECT finding_id FROM replay_results").fetchall()
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 5 and first == again
    conn.close()


def test_interrupted_v5_migration_rolls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "t.db"
    _v4_db(db, monkeypatch)
    real = storage._apply_v5

    def crash(conn: sqlite3.Connection) -> None:
        real(conn)
        raise sqlite3.OperationalError("simulated crash")

    monkeypatch.setattr(storage, "_apply_v5", crash)
    with pytest.raises(StorageError, match="v4 -> v5"):
        connect(db)
    raw = sqlite3.connect(db)
    assert raw.execute("PRAGMA user_version").fetchone()[0] == 4
    assert "finding_id" not in {r[1] for r in raw.execute("PRAGMA table_info(anomalies)")}
    assert "finding_reviews" not in {r[0] for r in raw.execute("SELECT name FROM sqlite_master")}
    assert raw.execute("SELECT count(*) FROM anomalies").fetchone()[0] == 2
    raw.close()
    monkeypatch.setattr(storage, "_apply_v5", real)
    conn = connect(db)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 5
    conn.close()


def test_apply_reviews_is_atomic_and_keeps_first_reviewed_at(tmp_path: Path) -> None:
    conn = connect(tmp_path / "t.db")
    repo = Repository(conn)
    pid = repo.create_project("p", "c")
    row = repo.upsert_anomaly(pid, _anomaly("3333333333333333"))
    repo.apply_reviews(pid, [(row.finding_id, True, None)], now="T1")
    repo.apply_reviews(pid, [(row.finding_id, True, "later note")], now="T2")
    got = repo.get_anomaly(pid, "3333333333333333")
    assert got is not None and got.reviewed_at == "T1"
    assert repo.list_finding_reviews(pid)[row.finding_id] == (None, "later note")
    rp = "rp_" + "0" * 16
    with pytest.raises(StorageError):
        repo.apply_reviews(pid, [(rp, True, "ok"), (row.finding_id, False, "x" * 501)], now="T3")
    assert rp not in repo.list_finding_reviews(pid)  # nothing from the failed batch was written
    conn.close()
