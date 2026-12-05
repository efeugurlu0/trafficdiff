"""N-role Authorization Boundary Matrix: endpoint view, concrete-resource view, CLI and export."""

import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from trafficdiff.cli import EXIT_ERROR, EXIT_OK, EXIT_USAGE, app
from trafficdiff.config import NoiseConfig
from trafficdiff.exporter import MATRIX_BUDGET_SHARE, export_report
from trafficdiff.identity import concrete_resource_hash
from trafficdiff.importer import CapturedExchange
from trafficdiff.matrix import (
    RoleMatrix,
    build_matrix,
    build_role_matrix,
    keep_role_rows,
    observe_n,
    render_role_matrix_json,
    render_role_matrix_md,
)
from trafficdiff.noise import NoiseFilter
from trafficdiff.priority import PRIORITY_NOTE

ROOT = Path(__file__).resolve().parent.parent
KEY = b"m" * 32
UNAUTH = ("unauth",)
VERDICTS = re.compile(r"(?i)\bidor\b|exploitable|\bvulnerable\b|vulnerability confirmed|confirmed idor|bypass(ed)?\b|severity:")
runner = CliRunner()


def _ex(path: str, body: Any, status: int = 200) -> CapturedExchange:
    return CapturedExchange(
        method="GET", url=f"https://api.target.com{path}", host="api.target.com", path=path, query_keys=(),
        status_code=status, request_headers=(), response_headers=(), response_mime="application/json",
        response_body=json.dumps(body),
        concrete_resource_hash=concrete_resource_hash(KEY, "api.target.com", path, f"https://api.target.com{path}"),
    )


def _sides() -> dict[str, list[CapturedExchange]]:
    return {
        "admin": [
            _ex("/api/invoices/101", {"id": 1, "amount": 5, "internalNote": "x"}),
            _ex("/api/invoices/202", {"id": 2, "amount": 6, "internalNote": "y"}),
            _ex("/api/public/config", {"v": 1}),
            _ex("/api/admin/stats", {"users": 3}),
            _ex("/api/health", {"ok": True}),
            _ex("/api/me", {"id": 1, "name": "a"}),
        ],
        "member": [
            _ex("/api/invoices/101", {"id": 1, "amount": 5}),
            _ex("/api/public/config", {"v": 1}),
            _ex("/api/admin/stats", {"error": "denied"}, 403),
            _ex("/api/me", {"id": 2, "name": "b"}),
        ],
        "guest": [
            _ex("/api/invoices/101", {"error": "denied"}, 403),
            _ex("/api/public/config", {"v": 1}),
            _ex("/api/me", {"id": 3, "name": "c"}),
        ],
        "unauth": [
            _ex("/api/invoices/101", {"error": "login"}, 401),
            _ex("/api/public/config", {"v": 1}),
        ],
    }


def _rows(m: RoleMatrix) -> dict[str, Any]:
    return {r.endpoint.removeprefix("api.target.com"): r for r in m.rows}


# --- observation labels --------------------------------------------------------------------------

@pytest.mark.parametrize(("statuses", "obs"), [
    ((200, 200, 200), "same_status_review"),
    ((200, 403, None), "access_diverged"),
    ((200, 200, 404), "access_diverged"),
    ((200, 500, 200), "status_diverged"),
    ((401, 403, 403), "status_diverged"),
    ((None, 200, None), "single_context_only"),
])
def test_observe_n(statuses: tuple[int | None, ...], obs: str) -> None:
    assert observe_n(statuses) == obs


def test_observe_n_rejects_empty() -> None:
    with pytest.raises(ValueError):
        observe_n((None, None))


# --- endpoint level --------------------------------------------------------------------------------

def test_n_role_rows_statuses_schema_and_priority() -> None:
    m = build_role_matrix(_sides(), ["admin", "member", "guest", "unauth"], UNAUTH)
    assert m.roles == ("admin", "member", "guest", "unauth") and m.unauthenticated == ("unauth",)
    rows = _rows(m)
    inv = rows["/api/invoices/{id}"]
    assert inv.statuses == (200, 200, 403, 401)
    assert (inv.observation, inv.schema, inv.review_priority) == ("access_diverged", "diverged", "R1")
    cfg = rows["/api/public/config"]
    assert (cfg.observation, cfg.review_priority) == ("same_status_review", "R0")
    stats = rows["/api/admin/stats"]
    assert (stats.statuses, stats.schema, stats.review_priority) == ((200, 403, None, None), "-", "R2")
    assert (rows["/api/health"].observation, rows["/api/health"].review_priority) == ("single_context_only", "R3")
    me = rows["/api/me"]
    assert (me.schema, me.review_priority, me.statuses[-1]) == ("same", "R3", None)
    assert [r.review_priority for r in m.rows] == ["R0", "R1", "R2", "R3", "R3"]


def test_role_order_subset_and_auto_discovery() -> None:
    sub = build_role_matrix(_sides(), ["member", "admin"], UNAUTH)
    assert sub.roles == ("member", "admin") and sub.unauthenticated == ()
    assert _rows(sub)["/api/admin/stats"].statuses == (403, 200)
    assert build_role_matrix(_sides()).roles == ("admin", "guest", "member", "unauth")


def test_without_unauth_label_no_r0() -> None:
    m = build_role_matrix(_sides(), None, ())
    assert _rows(m)["/api/public/config"].review_priority == "R3"


def test_noise_rules_apply_to_schema_comparison() -> None:
    ignore = NoiseFilter(NoiseConfig(ignore_json_paths=["internalNote"])).ignores_json_path
    m = build_role_matrix(_sides(), None, UNAUTH, ignore)
    inv = _rows(m)["/api/invoices/{id}"]
    assert (inv.schema, inv.review_priority) == ("same", "R2")


def test_two_roles_agree_with_legacy_matrix() -> None:
    s = _sides()
    legacy = {r.endpoint: r.observation for r in build_matrix(s["admin"], s["member"], "admin", "member").rows}
    n = {r.endpoint: r.observation for r in build_role_matrix(s, ["admin", "member"]).rows}
    assert set(legacy) == set(n)
    for ep, obs in legacy.items():
        assert n[ep] == ("single_context_only" if obs in ("role_a_only", "role_b_only") else obs)


# --- concrete-resource level ------------------------------------------------------------------------

def test_resource_counts_parity_and_priority() -> None:
    m = build_role_matrix(_sides(), ["admin", "member", "guest", "unauth"], UNAUTH)
    res = {r.endpoint.removeprefix("api.target.com"): r for r in m.resources}
    inv = res["/api/invoices/{id}"]
    assert inv.resources == (2, 1, 1, 1) and inv.shared == 1 and inv.status_mismatch == 1
    assert inv.review_priority == "R2"
    cfg = res["/api/public/config"]
    assert (cfg.shared, cfg.status_mismatch, cfg.review_priority) == (1, 0, "R0")
    assert res["/api/health"].review_priority == "R3" and res["/api/health"].shared == 0


def test_resource_view_skips_captures_without_hash() -> None:
    plain = _ex("/x", {}).model_copy(update={"concrete_resource_hash": None})
    m = build_role_matrix({"a": [plain], "b": [plain]})
    assert len(m.rows) == 1 and m.resources == ()


def test_resource_view_never_shows_hashes() -> None:
    m = build_role_matrix(_sides(), None, UNAUTH)
    text = render_role_matrix_json(m) + render_role_matrix_md(m)
    for ex in _sides()["admin"]:
        assert ex.concrete_resource_hash and ex.concrete_resource_hash[:12] not in text
    assert "101" not in text and "202" not in text


# --- trimming / rendering -------------------------------------------------------------------------

def test_keep_role_rows() -> None:
    m = build_role_matrix(_sides(), None, UNAUTH)
    total = len(m.rows) + len(m.resources)
    kept = keep_role_rows(m, 3)
    assert len(kept.rows) == 3 and kept.resources == () and kept.omitted == total - 3
    assert kept.rows == m.rows[:3]
    assert keep_role_rows(m, total) is m and len(keep_role_rows(m, 0).rows) == 0


def test_render_md_and_json() -> None:
    m = build_role_matrix(_sides(), ["admin", "member", "guest", "unauth"], UNAUTH)
    md = render_role_matrix_md(m)
    assert "| Priority | Method | Endpoint | admin | member | guest | unauth | Schema (2xx) | Observation |" in md
    assert "4 auth contexts" in md and PRIORITY_NOTE in md and "## Concrete resource observations" in md
    doc = json.loads(render_role_matrix_json(m))
    assert doc["roles"] == ["admin", "member", "guest", "unauth"]
    assert doc["rows"][0]["statuses"] == {"admin": 200, "member": 200, "guest": 200, "unauth": 200}
    assert doc["rows"][0]["review_priority"] == "R0" and doc["review_priority_note"] == PRIORITY_NOTE
    assert doc["resources"][0]["resources_per_context"]["admin"] == 1
    assert not VERDICTS.search(md) and not VERDICTS.search(json.dumps(doc))


def test_pipe_in_role_label_escaped() -> None:
    m = build_role_matrix({"a|b": [_ex("/x", {})], "c": [_ex("/x", {})]})
    assert "a\\|b" in render_role_matrix_md(m)


@pytest.mark.parametrize("fmt", ["md", "json"])
def test_export_caps_n_role_matrix(fmt: str) -> None:
    sides = {r: [_ex(f"/api/e{i}", {"i": i}, 200 if r != "guest" else 403) for i in range(150)]
             for r in ("admin", "member", "guest", "unauth")}
    m = build_role_matrix(sides, None, UNAUTH)
    base = export_report([], "p", fmt, budget=8000)  # type: ignore[arg-type]
    out = export_report([], "p", fmt, budget=8000, matrix=m)  # type: ignore[arg-type]
    assert len(out) - len(base) <= 8000 * MATRIX_BUDGET_SHARE + 200
    if fmt == "json":
        bm = json.loads(out)["boundary_matrix"]
        assert bm["omitted"] > 0 and bm["rows"][0]["review_priority"] == "R0"
    else:
        assert "auth contexts" in out and "rows omitted (budget)" in out


# --- CLI ---------------------------------------------------------------------------------------------

def _entry(path: str, body: Any, status: int = 200) -> dict[str, Any]:
    return {"request": {"method": "GET", "url": f"https://api.target.com{path}", "headers": []},
            "response": {"status": status, "headers": [{"name": "Content-Type", "value": "application/json"}],
                         "content": {"mimeType": "application/json", "text": json.dumps(body)}}}


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    shutil.copy(ROOT / "config.yaml", tmp_path / "config.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    for role, items in _sides().items():
        entries = [_entry(e.path, json.loads(e.response_body or "null"), e.status_code) for e in items]
        (tmp_path / f"{role}.har").write_text(json.dumps({"log": {"entries": entries}}))
    assert runner.invoke(app, ["init", "n"]).exit_code == EXIT_OK
    for role in ("admin", "member", "guest", "unauth"):
        assert runner.invoke(app, ["import", f"{role}.har", "-p", "n", "-l", role]).exit_code == EXIT_OK
    return tmp_path


def _run(*args: str) -> Any:
    return runner.invoke(app, list(args))


def test_cli_matrix_auto_discovers_roles(ws: Path) -> None:
    r = _run("matrix", "-p", "n", "-f", "json")
    assert r.exit_code == EXIT_OK
    doc = json.loads(r.output)
    assert doc["roles"] == ["admin", "guest", "member", "unauth"] and doc["unauthenticated_contexts"] == ["unauth"]
    rows = {x["endpoint"]: x for x in doc["rows"]}
    assert rows["api.target.com/api/invoices/{id}"]["statuses"] == {
        "admin": 200, "guest": 403, "member": 200, "unauth": 401}
    inv = {x["endpoint"]: x for x in doc["resources"]}["api.target.com/api/invoices/{id}"]
    assert inv["resources_per_context"] == {"admin": 2, "guest": 1, "member": 1, "unauth": 1}
    assert inv["shared_resources"] == 1 and inv["status_class_mismatches"] == 1


def test_cli_matrix_roles_filter_and_file(ws: Path) -> None:
    r = _run("matrix", "-p", "n", "--roles", "unauth, admin", "-o", "m.md")
    assert r.exit_code == EXIT_OK and "2 auth contexts" in r.output and PRIORITY_NOTE in r.output
    md = (ws / "m.md").read_text()
    assert "| Priority | Method | Endpoint | unauth | admin |" in md
    assert _run("matrix", "-p", "n", "--roles", "all", "-f", "json").exit_code == EXIT_OK


def test_cli_matrix_legacy_two_role_layout_unchanged(ws: Path) -> None:
    doc = json.loads(_run("matrix", "-p", "n", "--a", "admin", "--b", "member", "-f", "json").output)
    assert doc["role_a"] == "admin" and "role_a_status" in doc["rows"][0] and "roles" not in doc


def test_cli_matrix_usage_and_operational_errors(ws: Path) -> None:
    assert _run("matrix", "-p", "n", "--roles", "admin").exit_code == EXIT_USAGE
    assert _run("matrix", "-p", "n", "--roles", "admin,admin").exit_code == EXIT_USAGE
    assert _run("matrix", "-p", "n", "--roles", "admin,member", "--a", "admin", "--b", "member").exit_code == EXIT_USAGE
    assert _run("matrix", "-p", "n", "--a", "admin").exit_code == EXIT_USAGE
    assert _run("matrix", "-p", "n", "--roles", "admin,nobody").exit_code == EXIT_ERROR
    assert _run("init", "solo").exit_code == EXIT_OK
    _run("import", "admin.har", "-p", "solo", "-l", "admin")
    assert _run("matrix", "-p", "solo").exit_code == EXIT_ERROR


def test_cli_export_with_roles(ws: Path) -> None:
    assert _run("export", "-p", "n", "-f", "json", "-o", "r.json", "--roles", "all").exit_code == EXIT_OK
    doc = json.loads((ws / "r.json").read_text())
    assert doc["boundary_matrix"]["roles"] == ["admin", "guest", "member", "unauth"]
    assert doc["boundary_matrix"]["rows"][0]["review_priority"] == "R0"
    assert _run("export", "-p", "n", "-f", "md", "-o", "r.md", "--roles", "admin,guest").exit_code == EXIT_OK
    assert "(2 auth contexts)" in (ws / "r.md").read_text()
    _run("export", "-p", "n", "-f", "json", "-o", "x.json", "--roles", "all", "--no-matrix")
    assert "boundary_matrix" not in json.loads((ws / "x.json").read_text())
    assert _run("export", "-p", "n", "--roles", "admin").exit_code == EXIT_USAGE


def test_cli_export_defaults_to_n_role_matrix(ws: Path) -> None:
    assert _run("export", "-p", "n", "-f", "json", "-o", "d.json", "--budget", "40000").exit_code == EXIT_OK
    bm = json.loads((ws / "d.json").read_text())["boundary_matrix"]
    assert bm["roles"] == ["admin", "guest", "member", "unauth"] and bm["resources"]
    # a diff on two of the four roles does not shrink the default to that pair
    assert _run("diff", "-p", "n", "--a", "admin", "--b", "member").exit_code == EXIT_OK
    _run("export", "-p", "n", "-f", "json", "-o", "e.json")
    assert json.loads((ws / "e.json").read_text())["boundary_matrix"]["roles"] == [
        "admin", "guest", "member", "unauth"]
    # explicit pair keeps the two-role layout; --roles still filters
    _run("export", "-p", "n", "-f", "json", "-o", "p.json", "--a", "admin", "--b", "member")
    assert json.loads((ws / "p.json").read_text())["boundary_matrix"]["role_a"] == "admin"
    _run("export", "-p", "n", "-f", "json", "-o", "f.json", "--roles", "admin,unauth")
    assert json.loads((ws / "f.json").read_text())["boundary_matrix"]["roles"] == ["admin", "unauth"]
    md = _run("export", "-p", "n", "-f", "md", "-o", "d.md")
    assert md.exit_code == EXIT_OK and "(4 auth contexts)" in (ws / "d.md").read_text()


def test_cli_export_two_role_project_keeps_legacy_layout(ws: Path) -> None:
    assert _run("init", "two").exit_code == EXIT_OK
    _run("import", "admin.har", "-p", "two", "-l", "A")
    _run("import", "member.har", "-p", "two", "-l", "B")
    _run("diff", "-p", "two", "--a", "A", "--b", "B")
    _run("export", "-p", "two", "-f", "json", "-o", "t.json")
    bm = json.loads((ws / "t.json").read_text())["boundary_matrix"]
    assert bm["role_a"] == "A" and bm["role_b"] == "B" and "roles" not in bm


def test_cli_export_single_role_project_has_no_matrix(ws: Path) -> None:
    assert _run("init", "solo").exit_code == EXIT_OK
    _run("import", "admin.har", "-p", "solo", "-l", "admin")
    _run("export", "-p", "solo", "-f", "json", "-o", "s.json")
    assert "boundary_matrix" not in json.loads((ws / "s.json").read_text())
