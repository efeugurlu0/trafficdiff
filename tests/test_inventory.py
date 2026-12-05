from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from trafficdiff.config import HostMatcher, ScopeConfig
from trafficdiff.importer import import_har
from trafficdiff.inventory import (
    build_inventory,
    endpoint_key,
    index_captures,
    normalize_content_type,
    template_path,
)
from trafficdiff.storage import CaptureIn, Repository, connect


@dataclass(frozen=True)
class Ex:
    path: str
    method: str = "GET"
    host: str = "api.target.com"
    query_keys: tuple[str, ...] = ()
    response_mime: str = "application/json"


@pytest.fixture
def repo(tmp_path: Path) -> Iterator[Repository]:
    conn = connect(tmp_path / "t.db")
    yield Repository(conn)
    conn.close()


# --- happy path -------------------------------------------------------------

@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/api/users/42", "/api/users/{id}"),
        ("/api/users/550e8400-e29b-41d4-a716-446655440000/orders", "/api/users/{id}/orders"),
        ("/api/files/0123456789abcdef0123", "/api/files/{id}"),
        ("/api/orgs/7/users/8", "/api/orgs/{id}/users/{id}"),
        ("/api/users/me", "/api/users/me"),
        ("/", "/"),
        ("", "/"),
    ],
)
def test_template_path(path: str, expected: str) -> None:
    assert template_path(path) == expected


def test_grouping_and_hit_counts() -> None:
    inv = build_inventory([
        Ex("/api/users/1", query_keys=("b", "a")),
        Ex("/api/users/2", query_keys=("a", "b")),
        Ex("/api/users/3", query_keys=("a",)),
        Ex("/api/users/4", method="post"),
        Ex("/api/users/5", response_mime="text/html"),
    ])
    by = {(s.key.method, s.key.query_keys, s.key.content_type): s.hit_count for s in inv}
    assert by[("GET", ("a", "b"), "application/json")] == 2
    assert by[("GET", ("a",), "application/json")] == 1
    assert by[("POST", (), "application/json")] == 1
    assert by[("GET", (), "text/html")] == 1
    assert {s.key.path_template for s in inv} == {"/api/users/{id}"}


# --- edge cases -------------------------------------------------------------

@pytest.mark.parametrize(
    "segment",
    ["v1", "abc123", "deadbeef", "user-42", "2fa", "0123456789abcde"],  # short hex (15) is kept
)
def test_non_id_segments_kept(segment: str) -> None:
    assert template_path(f"/api/{segment}") == f"/api/{segment}"


def test_trailing_and_double_slashes_normalized() -> None:
    assert template_path("/api//users/9/") == "/api/users/{id}"


def test_content_type_normalized() -> None:
    assert normalize_content_type("Application/JSON; charset=utf-8") == "application/json"
    assert normalize_content_type("") == ""
    assert endpoint_key(Ex("/x", host="API.Target.com")).host == "api.target.com"


# --- security-relevant: no cross-host/method merging -------------------------

def test_hosts_and_methods_never_merged() -> None:
    inv = build_inventory([
        Ex("/api/users/1", host="api.target.com"),
        Ex("/api/users/1", host="admin.target.com"),
        Ex("/api/users/1", method="DELETE"),
    ])
    assert len(inv) == 3 and all(s.hit_count == 1 for s in inv)


# --- storage integration (importer -> storage -> inventory) ------------------

def test_index_captures_persists_endpoints(fixtures_dir: Path, repo: Repository) -> None:
    matcher = HostMatcher(ScopeConfig(allowed_hosts=["target.com", "*.target.com"]))
    res = import_har(fixtures_dir / "har_valid.har", matcher)
    pid = repo.create_project("p", "config.yaml")
    for ex in res.exchanges:
        repo.add_capture(pid, CaptureIn(role_label="A", source_file=res.source_file, **ex.model_dump()))
    # a second hit on the same endpoint from role B
    first = res.exchanges[0]
    repo.add_capture(pid, CaptureIn(role_label="B", source_file=res.source_file,
                                    **first.model_copy(update={"path": "/api/users/43"}).model_dump()))
    caps = repo.list_captures(pid)
    assert index_captures(repo, pid, caps) == 2
    eps = {e.path_template: e for e in repo.list_endpoints(pid)}
    assert eps["/api/users/{id}"].hit_count == 2
    assert eps["/api/users/{id}"].query_keys == ("a", "b")
    assert eps["/api/orders"].hit_count == 1 and eps["/api/orders"].method == "POST"
    assert all(c.endpoint_id is not None for c in repo.list_captures(pid))
