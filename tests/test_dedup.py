import hashlib
import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from trafficdiff.dedup import (
    LIMITATIONS,
    build_evidence,
    compute_signature,
    record_diffs,
    record_findings,
    signature_of,
    to_anomaly,
)
from trafficdiff.differ import diff_roles
from trafficdiff.storage import Repository, connect


@dataclass(frozen=True)
class Ex:
    path: str = "/api/users/1"
    response_body: str | None = None
    status_code: int = 200
    response_headers: tuple[tuple[str, str], ...] = (("Content-Type", "application/json"),)
    method: str = "GET"
    host: str = "api.target.com"
    query_keys: tuple[str, ...] = ()
    response_mime: str = "application/json"


T1, T2, T3 = "2026-12-01T00:00:00+00:00", "2026-12-02T00:00:00+00:00", "2026-12-03T00:00:00+00:00"


@pytest.fixture
def repo(tmp_path: Path) -> Iterator[Repository]:
    conn = connect(tmp_path / "t.db")
    yield Repository(conn)
    conn.close()


def _diff(a_body: str, b_body: str, path: str = "/api/users/1", **kw: object):  # type: ignore[no-untyped-def]
    [d] = diff_roles([Ex(path, a_body, **kw)], [Ex(path, b_body, **kw)])  # type: ignore[arg-type]
    return d


# --- signature -------------------------------------------------------------------

def test_signature_matches_spec_formula() -> None:
    expected = hashlib.sha256(b"GET:api.target.com/api/users/{id}:$.a,$.b:key_presence,value_changed").hexdigest()[:16]
    assert compute_signature("GET", "api.target.com/api/users/{id}", ["$.b", "$.a"],
                             ["value_changed", "key_presence"]) == expected
    assert len(expected) == 16


def test_signature_ignores_values_and_ids() -> None:
    """Same structural finding with different values / path IDs -> same signature."""
    d1 = _diff('{"id": 1, "email": "[EMAIL]"}', '{"id": 1}', "/api/users/1")
    d2 = _diff('{"id": 7, "email": "[EMAIL]"}', '{"id": 7}', "/api/users/7")
    assert signature_of(d1) == signature_of(d2)


@pytest.mark.parametrize(
    "other",
    [
        dict(a='{"id": 1, "name": "x"}', b='{"id": 1}'),                        # different path
        dict(a='{"id": 1, "email": "[EMAIL]"}', b='{"id": 1}', method="POST"),  # different method
        dict(a='{"id": 1, "email": "[EMAIL]"}', b='{"id": 1}', path="/api/orders/1"),  # endpoint
        dict(a='{"id": 1, "email": 5}', b='{"id": 1, "email": "x"}'),           # different kind
    ],
)
def test_distinct_findings_get_distinct_signatures(other: dict[str, str]) -> None:
    base = _diff('{"id": 1, "email": "[EMAIL]"}', '{"id": 1}')
    path = other.pop("path", "/api/users/1")
    d = _diff(other.pop("a"), other.pop("b"), path, **other)
    assert signature_of(d) != signature_of(base)


# --- upsert / collapse -------------------------------------------------------------

def test_repeat_runs_collapse_and_bump_count(repo: Repository) -> None:
    pid = repo.create_project("p", "config.yaml")
    d = _diff('{"items": []}', '{"items": [{"id": 1}]}')
    first = record_diffs(repo, pid, [d], "A", "B", now=T1)
    second = record_diffs(repo, pid, [d], "A", "B", now=T2)
    assert (first.new, first.repeated, second.new, second.repeated) == (1, 0, 0, 1)
    [row] = repo.list_anomalies(pid)
    assert row.occurrence_count == 2 and row.first_seen_at == T1 and row.last_seen_at == T2
    assert row.classification == "structural_anomaly" and row.confidence == "high"
    assert row.limitations == LIMITATIONS["structural_anomaly"]


def test_duplicates_within_one_batch_collapse(repo: Repository) -> None:
    pid = repo.create_project("p", "config.yaml")
    d1 = _diff('{"id": 1, "email": "[EMAIL]"}', '{"id": 1}', "/api/users/1")
    d2 = _diff('{"id": 2, "email": "[EMAIL]"}', '{"id": 2}', "/api/users/2")
    rep = record_findings(repo, pid, [to_anomaly(d1, "A", "B"), to_anomaly(d2, "A", "B")], now=T1)
    assert (rep.new, rep.repeated, len(rep.rows)) == (1, 1, 1)
    assert rep.rows[0].occurrence_count == 2


def test_distinct_findings_not_dropped(repo: Repository) -> None:
    pid = repo.create_project("p", "config.yaml")
    a = [Ex("/api/x", '{"k": []}'), Ex("/api/y", '{"k": 1}'), Ex("/api/z", "{}")]
    b = [Ex("/api/x", '{"k": [1]}'), Ex("/api/y", '{"k": 2}'), Ex("/api/z", "{}", status_code=403)]
    rep = record_diffs(repo, pid, diff_roles(a, b), "A", "B", now=T1)
    assert (rep.new, rep.repeated) == (3, 0)
    assert len({r.signature_id for r in repo.list_anomalies(pid)}) == 3


def test_reviewed_state_survives_reoccurrence(repo: Repository) -> None:
    pid = repo.create_project("p", "config.yaml")
    d = _diff('{"a": 1}', '{}')
    sig = record_diffs(repo, pid, [d], "A", "B", now=T1).rows[0].signature_id
    assert repo.mark_reviewed(pid, sig, now=T2)
    record_diffs(repo, pid, [d], "A", "B", now=T3)
    row = repo.get_anomaly(pid, sig)
    assert row is not None and row.reviewed and row.occurrence_count == 2 and row.last_seen_at == T3
    assert repo.list_anomalies(pid) == []  # still skipped by default


def test_same_signature_isolated_per_project(repo: Repository) -> None:
    p1, p2 = repo.create_project("p1", "c"), repo.create_project("p2", "c")
    d = _diff('{"a": 1}', '{}')
    assert record_diffs(repo, p1, [d], "A", "B").new == 1
    assert record_diffs(repo, p2, [d], "A", "B").new == 1
    assert repo.list_anomalies(p1)[0].occurrence_count == 1


def test_evidence_and_endpoint_ids_attached(repo: Repository) -> None:
    pid = repo.create_project("p", "config.yaml")
    eid = repo.upsert_endpoint(pid, "GET", "api.target.com", "/api/users/{id}", (), "application/json")
    a, b = Ex(response_body='{"id": 1, "email": "[EMAIL]"}'), Ex(response_body='{"id": 1}')
    [d] = diff_roles([a], [b])
    ev = build_evidence(d, a, b)
    row = record_diffs(repo, pid, [d], "A", "B", evidence={d.key: ev}, endpoint_ids={d.key: eid}).rows[0]
    assert row.endpoint_id == eid and json.loads(row.redacted_evidence)["b"]["body"] == {"id": 1}


# --- evidence: security-critical ------------------------------------------------------

def test_evidence_is_valid_json_and_guards_leaks() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"
    a = Ex(response_body=json.dumps({"bio": f"mail bob@example.test {jwt}"}))
    b = Ex(response_body='{"other": 1}')
    [d] = diff_roles([a], [b])
    ev = build_evidence(d, a, b)
    data = json.loads(ev)
    assert "bob@example.test" not in ev and jwt not in ev
    assert data["a"]["body"]["bio"] == "mail [EMAIL] [JWT]"
    assert data["endpoint"] == "GET api.target.com/api/users/{id}"


def test_evidence_for_endpoint_only_in_one_role() -> None:
    a = Ex(response_body="<html/>")
    [d] = diff_roles([a], [])
    data = json.loads(build_evidence(d, a, None))
    assert data["b"] is None and data["a"]["body"] == "<html/>"
    assert to_anomaly(d, "A", "B").classification == "informational_observation"
