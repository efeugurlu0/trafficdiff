"""Authorization Boundary Matrix: neutral status observations, CLI and export section."""

import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from trafficdiff.cli import EXIT_OK, EXIT_USAGE, app
from trafficdiff.differ import STATUS_CODE, diff_roles
from trafficdiff.exporter import MATRIX_BUDGET_SHARE, export_report
from trafficdiff.matrix import (
    COLUMNS,
    BoundaryMatrix,
    MatrixRow,
    build_matrix,
    keep_rows,
    observe,
    render_matrix_json,
    render_matrix_md,
)
from trafficdiff.storage import AnomalyRow

ROOT = Path(__file__).resolve().parent.parent
VERDICTS = re.compile(r"(?i)\bidor\b|exploitable|vulnerability confirmed|confirmed idor|bypass(ed)?\b")
runner = CliRunner()


@dataclass(frozen=True)
class Ex:
    path: str = "/api/items"
    response_body: str | None = "{}"
    status_code: int = 200
    response_headers: tuple[tuple[str, str], ...] = ()
    method: str = "GET"
    host: str = "api.target.com"
    query_keys: tuple[str, ...] = ()
    response_mime: str = "application/json"


# --- observation labels -----------------------------------------------------------------

@pytest.mark.parametrize(
    ("sa", "sb", "obs"),
    [
        (200, 200, "same_status_review"),
        (403, 403, "same_status_review"),
        (200, 403, "access_diverged"),
        (200, 401, "access_diverged"),
        (204, 404, "access_diverged"),
        (404, 200, "access_diverged"),
        (200, 500, "status_diverged"),
        (302, 200, "status_diverged"),
        (401, 403, "status_diverged"),
        (200, None, "role_a_only"),
        (None, 403, "role_b_only"),
    ],
)
def test_observe(sa: int | None, sb: int | None, obs: str) -> None:
    assert observe(sa, sb) == obs


def test_observe_requires_one_side() -> None:
    with pytest.raises(ValueError):
        observe(None, None)


def test_build_matrix_rows_per_normalized_endpoint() -> None:
    a = [Ex("/api/users/1"), Ex("/api/users/2", status_code=500), Ex("/api/admin"), Ex("/api/a-only"),
         Ex("/api/users/1", method="DELETE", status_code=204)]
    b = [Ex("/api/users/9", status_code=403), Ex("/api/admin"), Ex("/api/b-only", status_code=404),
         Ex("/api/users/9", method="DELETE", status_code=403)]
    m = build_matrix(a, b, "user", "guest")
    got = {(r.method, r.endpoint): (r.status_a, r.status_b, r.observation) for r in m.rows}
    assert got == {
        ("DELETE", "api.target.com/api/users/{id}"): (204, 403, "access_diverged"),
        ("GET", "api.target.com/api/users/{id}"): (200, 403, "access_diverged"),  # first capture wins
        ("GET", "api.target.com/api/admin"): (200, 200, "same_status_review"),
        ("GET", "api.target.com/api/a-only"): (200, None, "role_a_only"),
        ("GET", "api.target.com/api/b-only"): (None, 404, "role_b_only"),
    }
    assert build_matrix(a, b, "user", "guest") == m  # deterministic


def test_query_keys_shown_in_endpoint() -> None:
    m = build_matrix([Ex(query_keys=("page", "q"))], [])
    assert m.rows[0].endpoint == "api.target.com/api/items?page,q"


def test_status_stays_out_of_structural_anomalies() -> None:
    """Status differences are matrix observations; the differ keeps them informational."""
    [d] = diff_roles([Ex(status_code=200)], [Ex(status_code=403)])
    assert d.anomaly_types == (STATUS_CODE,) and d.classification == "informational_observation"


# --- rendering --------------------------------------------------------------------------

def _matrix() -> BoundaryMatrix:
    return BoundaryMatrix("A", "B", (
        MatrixRow("GET", "api.target.com/x|y", 200, 403, "access_diverged"),
        MatrixRow("POST", "api.target.com/z", None, 201, "role_b_only"),
    ))


def test_markdown_table_columns_and_escaping() -> None:
    md = render_matrix_md(_matrix())
    assert "| " + " | ".join(COLUMNS) + " |" in md
    assert "| GET | api.target.com/x\\|y | 200 | 403 | access_diverged |" in md
    assert "| POST | api.target.com/z | - | 201 | role_b_only |" in md
    assert not VERDICTS.search(md)


def test_json_rendering() -> None:
    doc = json.loads(render_matrix_json(_matrix()))
    assert doc["role_a"] == "A" and doc["omitted"] == 0
    assert doc["rows"][1] == {"method": "POST", "endpoint": "api.target.com/z", "role_a_status": None,
                              "role_b_status": 201, "observation": "role_b_only"}


def test_keep_rows_drops_lowest_priority_first() -> None:
    m = BoundaryMatrix("A", "B", (
        MatrixRow("GET", "/1", 200, None, "role_a_only"),
        MatrixRow("GET", "/2", 200, 200, "same_status_review"),
        MatrixRow("GET", "/3", None, 200, "role_b_only"),
        MatrixRow("GET", "/4", 200, 403, "access_diverged"),
    ))
    kept = keep_rows(m, 2)
    assert [r.endpoint for r in kept.rows] == ["/2", "/4"] and kept.omitted == 2


# --- export section -------------------------------------------------------------------

def _row(i: int) -> AnomalyRow:
    return AnomalyRow(
        id=i, project_id=1, signature_id=f"{i:016x}", endpoint_id=None, method="GET",
        endpoint_template=f"api.target.com/api/r{i}", role_a="A", role_b="B",
        classification="structural_anomaly", confidence="high", anomaly_types=("key_presence",),
        diff_paths=("$.k",), diff_summary="key_presence at $.k (A: present, B: absent)",
        redacted_evidence="{}", limitations="Passive.", occurrence_count=1,
        first_seen_at="t", last_seen_at="t", reviewed=False, reviewed_at=None,
    )


def _big_matrix(n: int) -> BoundaryMatrix:
    return BoundaryMatrix("A", "B", tuple(
        MatrixRow("GET", f"api.target.com/api/endpoint/number/{i}", 200, 200, "same_status_review")
        for i in range(n)
    ))


@pytest.mark.parametrize("fmt", ["md", "json"])
def test_export_includes_compact_matrix(fmt: str) -> None:
    text = export_report([_row(1)], "demo", fmt, matrix=_matrix())  # type: ignore[arg-type]
    if fmt == "json":
        doc = json.loads(text)
        assert doc["boundary_matrix"]["rows"][0]["observation"] == "access_diverged"
        assert doc["count"] == 1
    else:
        assert "## Authorization boundary matrix" in text and "access_diverged" in text
        assert text.index("## GET api.target.com/api/r1") < text.index("Authorization boundary matrix")


@pytest.mark.parametrize("fmt", ["md", "json"])
def test_matrix_never_starves_findings(fmt: str) -> None:
    budget = 4000
    rows = [_row(i) for i in range(3)]
    plain = export_report(rows, "demo", fmt, budget=budget)  # type: ignore[arg-type]
    text = export_report(rows, "demo", fmt, budget=budget, matrix=_big_matrix(500))  # type: ignore[arg-type]
    assert len(text) <= budget
    matrix_part = len(text) - len(plain)
    assert 0 < matrix_part <= budget * MATRIX_BUDGET_SHARE
    if fmt == "json":
        doc = json.loads(text)
        assert doc["count"] == 3 and doc["omitted"] == 0
        assert doc["boundary_matrix"]["omitted"] == 500 - len(doc["boundary_matrix"]["rows"]) > 0
    else:
        assert "rows omitted (budget)" in text


def test_tiny_budget_drops_matrix_section_entirely() -> None:
    text = export_report([_row(1)], "demo", "json", budget=300, matrix=_big_matrix(5))
    doc = json.loads(text)
    assert len(text) <= 300 and "boundary_matrix" not in doc


def test_export_without_matrix_unchanged() -> None:
    assert "boundary_matrix" not in json.loads(export_report([_row(1)], "demo", "json"))


# --- CLI ------------------------------------------------------------------------------

def _entry(url: str, status: int, body: Any, method: str = "GET") -> dict[str, Any]:
    return {
        "request": {"method": method, "url": url, "headers": []},
        "response": {"status": status, "headers": [{"name": "Content-Type", "value": "application/json"}],
                     "content": {"mimeType": "application/json", "text": json.dumps(body)}},
    }


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    shutil.copy(ROOT / "config.yaml", tmp_path / "config.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    har = lambda entries: json.dumps({"log": {"entries": entries}})  # noqa: E731
    (tmp_path / "a.har").write_text(har([
        _entry("https://api.target.com/api/users/1", 200, {"id": 1, "email": "[EMAIL]"}),
        _entry("https://api.target.com/api/admin/stats", 200, {"n": 1}),
        _entry("https://api.target.com/api/users/1", 204, {}, method="DELETE"),
        _entry("https://api.target.com/api/a-only", 200, {}),
    ]))
    (tmp_path / "b.har").write_text(har([
        _entry("https://api.target.com/api/users/2", 200, {"id": 2}),
        _entry("https://api.target.com/api/admin/stats", 403, {"error": "forbidden"}),
        _entry("https://api.target.com/api/users/2", 403, {}, method="DELETE"),
        _entry("https://api.target.com/api/b-only", 200, {}),
    ]))
    for args in (["init", "demo"], ["import", "har", "a.har", "-p", "demo", "-l", "A"],
                 ["import", "har", "b.har", "-p", "demo", "-l", "B"]):
        assert runner.invoke(app, args).exit_code == EXIT_OK
    return tmp_path


def test_matrix_command_markdown_stdout(ws: Path) -> None:
    r = runner.invoke(app, ["matrix", "-p", "demo", "--a", "A", "--b", "B"])
    assert r.exit_code == EXIT_OK, r.output
    out = r.output
    assert "| Method | Endpoint | Role A Status | Role B Status | Observation |" in out
    assert "| GET | api.target.com/api/admin/stats | 200 | 403 | access_diverged |" in out
    assert "| DELETE | api.target.com/api/users/{id} | 204 | 403 | access_diverged |" in out
    assert "| GET | api.target.com/api/users/{id} | 200 | 200 | same_status_review |" in out
    assert "| GET | api.target.com/api/a-only | 200 | - | role_a_only |" in out
    assert "| GET | api.target.com/api/b-only | - | 200 | role_b_only |" in out
    assert not VERDICTS.search(out)


def test_matrix_command_json_file(ws: Path) -> None:
    r = runner.invoke(app, ["matrix", "-p", "demo", "--a", "A", "--b", "B", "-f", "json", "-o", "m.json"])
    assert r.exit_code == EXIT_OK and "2 access_diverged" in r.output
    doc = json.loads((ws / "m.json").read_text())
    assert len(doc["rows"]) == 5 and doc["role_a"] == "A" and doc["role_b"] == "B"


def test_matrix_command_usage_errors(ws: Path) -> None:
    assert runner.invoke(app, ["matrix", "-p", "demo", "--a", "A", "--b", "A"]).exit_code == EXIT_USAGE
    assert runner.invoke(app, ["matrix", "-p", "demo", "--a", "A", "--b", "B", "-f", "x"]).exit_code == EXIT_USAGE
    assert runner.invoke(app, ["matrix", "-p", "demo", "--a", "A", "--b", "Z"]).exit_code == 1


def test_matrix_does_not_store_findings(ws: Path) -> None:
    runner.invoke(app, ["matrix", "-p", "demo", "--a", "A", "--b", "B"])
    assert "0 findings" in runner.invoke(app, ["list", "-p", "demo"]).output


def test_export_default_includes_matrix_from_diff_roles(ws: Path) -> None:
    assert runner.invoke(app, ["diff", "-p", "demo", "--a", "A", "--b", "B"]).exit_code == EXIT_OK
    assert runner.invoke(app, ["export", "-p", "demo", "-f", "json", "-o", "r.json"]).exit_code == EXIT_OK
    doc = json.loads((ws / "r.json").read_text())
    assert {r["observation"] for r in doc["boundary_matrix"]["rows"]} == {
        "access_diverged", "same_status_review", "role_a_only", "role_b_only",
    }
    assert all(i["classification"] in ("structural_anomaly", "informational_observation") for i in doc["items"])
    stats = [i for i in doc["items"] if i["endpoint"] == "GET api.target.com/api/admin/stats"]
    assert stats and stats[0]["classification"] == "informational_observation"


def test_export_no_matrix_and_explicit_labels(ws: Path) -> None:
    runner.invoke(app, ["export", "-p", "demo", "-f", "json", "-o", "n.json", "--no-matrix"])
    assert "boundary_matrix" not in json.loads((ws / "n.json").read_text())
    # no diff recorded yet: the default is the N-role matrix over every role in the database
    runner.invoke(app, ["export", "-p", "demo", "-f", "json", "-o", "i.json"])
    assert json.loads((ws / "i.json").read_text())["boundary_matrix"]["roles"] == ["A", "B"]
    r = runner.invoke(app, ["export", "-p", "demo", "-f", "md", "-o", "e.md", "--a", "A", "--b", "B"])
    assert r.exit_code == EXIT_OK and "## Authorization boundary matrix" in (ws / "e.md").read_text()
    assert runner.invoke(app, ["export", "-p", "demo", "--a", "A"]).exit_code == EXIT_USAGE

