"""v1.3 JS miner wiring: `import` (JS responses + inline scripts) and `capture` (guard-fetched scripts,
never recorded in the HAR) store value-free facts in `script_facts`; nothing raw reaches disk."""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest
import yaml
from capture_fakes import ORIGIN, FakeRequest, FakeResponse, FakeRoute, FakeSite, Page
from typer.testing import CliRunner

from passive_scenario import har_entry
from trafficdiff import cli
from trafficdiff.capture.guard import NetworkGuard
from trafficdiff.capture.harwriter import HarWriter
from trafficdiff.cli import EXIT_OK, app
from trafficdiff.passive.js_miner import MinerSettings, ScriptCollector
from trafficdiff.storage import Repository, connect

from capture_fakes import rules  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
runner = CliRunner()
AWS = "AKIAZ7Q2XKPL4MNB8RTY"
EMAIL = "js.canary.person@example.test"
TOKEN = "Zq8Lm3Np5Rt7Vx9Bc1De3Fg5Hj7Kl9"
USER_ID = "8675309123"
BUNDLE = (f'const API="/api/v1/admin/impersonate";fetch(`/api/v1/users/${{uid}}/export`);'
          f'const k="{AWS}";h={{Authorization:"Bearer {TOKEN}"}};x("/api/v1/profile/{USER_ID}");'
          f'y("/api/v1/u/{EMAIL}");gql`mutation PromoteUser($id: ID!) {{ promote(id: $id) }}`;'
          f'if(isFeatureEnabled("internal_debug_panel")){{}}')
CANARIES = (AWS, EMAIL, TOKEN, USER_ID, "Bearer " + TOKEN)


def _cfg(work: Path) -> None:
    cfg = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))
    cfg["scope"]["allowed_hosts"] = ["target.com", "*.target.com"]
    (work / "config.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    _cfg(tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    assert runner.invoke(app, ["init", "acme"]).exit_code == EXIT_OK
    return tmp_path


def _har(*entries: dict) -> str:
    return json.dumps({"log": {"version": "1.2", "creator": {"name": "t", "version": "1"}, "entries": list(entries)}})


def _rows(work: Path) -> list[tuple]:
    conn = sqlite3.connect(work / ".trafficdiff" / "trafficdiff.db")
    try:
        return conn.execute("SELECT role_label, host, script_route, source, facts FROM script_facts "
                            "ORDER BY host, script_route").fetchall()
    finally:
        conn.close()


def test_import_mines_js_and_inline_scripts(ws: Path) -> None:
    (ws / "a.har").write_text(_har(
        har_entry("GET", f"{ORIGIN}/static/js/main.3f9a8b7c6d5e4f21.js", 200, "application/javascript", BUNDLE),
        har_entry("GET", f"{ORIGIN}/home", 200, "text/html",
                  f'<html><script>window.cfg={{api:"/api/v1/internal/config",mail:"{EMAIL}"}}</script></html>'),
        har_entry("GET", "https://api.target.com/api/v1/me", 200, "application/json", '{"ok": true}'),
    ), encoding="utf-8")
    r = runner.invoke(app, ["import", "a.har", "-p", "acme", "-l", "A"])
    assert r.exit_code == EXIT_OK, r.output
    assert "2 scripts mined" in r.output
    rows = _rows(ws)
    assert [(x[0], x[1], x[2], x[3]) for x in rows] == [
        ("A", "app.target.com", "/home#inline", "import"),
        ("A", "app.target.com", "/static/js/main.{hash}.js", "import")]
    facts = json.loads(rows[1][4])
    assert {e["path"] for e in facts["endpoints"]} == {
        "/api/v1/admin/impersonate", "/api/v1/users/{id}/export", "/api/v1/profile/{id}"}
    assert facts["secrets"] == [{"pattern": "aws_access_key_id", "count": 1},
                                {"pattern": "hardcoded_bearer", "count": 1}]
    assert facts["graphql"] == [{"name": "PromoteUser", "type": "mutation"}]
    assert facts["flags"] == ["internal_debug_panel"]
    # re-import merges (idempotent) instead of duplicating
    assert runner.invoke(app, ["import", "a.har", "-p", "acme", "-l", "A"]).exit_code == EXIT_OK
    assert len(_rows(ws)) == 2
    for c in CANARIES:  # facts never hold a value
        assert c not in json.dumps([x[4] for x in rows]), c
    # the imported JS row keeps its Phase A-redacted body (as before v1.3); since v1.3 Phase A also masks
    # provider secrets, so no secret / token / email reaches SQLite at all
    raw = (ws / ".trafficdiff" / "trafficdiff.db").read_bytes()
    for c in (AWS, TOKEN, EMAIL):
        assert c.encode() not in raw, c


def test_import_with_js_mining_disabled_stores_nothing(ws: Path) -> None:
    cfg = yaml.safe_load((ws / "config.yaml").read_text(encoding="utf-8"))
    cfg["passive"]["js_mining"] = False
    (ws / "config.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    (ws / "a.har").write_text(_har(har_entry("GET", f"{ORIGIN}/app.js", 200, "text/javascript", BUNDLE)),
                              encoding="utf-8")
    r = runner.invoke(app, ["import", "a.har", "-p", "acme", "-l", "A"])
    assert r.exit_code == EXIT_OK and "scripts mined" not in r.output
    assert _rows(ws) == []


def test_import_summary_unchanged_without_scripts(ws: Path) -> None:
    (ws / "a.har").write_text(_har(har_entry("GET", "https://api.target.com/api/v1/me", 200, "application/json",
                                             "{}")), encoding="utf-8")
    r = runner.invoke(app, ["import", "a.har", "-p", "acme", "-l", "A"])
    assert r.output.strip().endswith("0 invalid)")


def test_guard_hands_in_scope_scripts_to_the_miner_and_never_records_them(tmp_path: Path) -> None:
    w = HarWriter(tmp_path / "c.har")
    g = NetworkGuard(rules(), w)
    col = ScriptCollector(MinerSettings(in_scope=lambda n: n.endswith("target.com")))
    g.on_script = col.add
    g.start_exploring()
    js = lambda req: FakeResponse(200, [("content-type", "application/javascript")], BUNDLE.encode())  # noqa: E731
    same = FakeRoute(FakeRequest("GET", ORIGIN + "/static/app.js", "script"), js)
    third = FakeRoute(FakeRequest("GET", "https://cdn.example.net/vendor.js", "script"), js)
    g.handle_route(same)
    g.handle_route(third)
    assert same.result[:2] == ("fulfill", 200) and third.result == ("continue",) and third.fetches == 0
    w.close()
    assert json.loads(w.path.read_text(encoding="utf-8"))["log"]["entries"] == []
    assert col.stats() == {"scripts_mined": 1, "skipped_oversize": 0, "endpoint_refs": 3, "graphql_operations": 1}
    ((host, route, facts),) = [(r.host, r.route, r.facts) for r in col.items()]
    assert (host, route) == ("app.target.com", "/static/app.js")
    for c in CANARIES:
        assert c not in json.dumps(facts)


def test_miner_errors_never_break_the_page(tmp_path: Path) -> None:
    g = NetworkGuard(rules(), HarWriter(tmp_path / "c.har"))

    def boom(*a: object) -> None:
        raise RuntimeError(TOKEN)

    g.on_script = boom
    g.start_exploring()
    r = FakeRoute(FakeRequest("GET", ORIGIN + "/static/app.js", "script"),
                  lambda req: FakeResponse(200, [("content-type", "text/javascript")], b"x"))
    g.handle_route(r)
    assert r.result[:2] == ("fulfill", 200)


def test_capture_cli_stores_script_facts_and_reports_counts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from capture_fakes import FakeBrowser

    shutil.copy(ROOT / "config.yaml", tmp_path / "config.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    monkeypatch.setattr(cli, "_capture_preflight", lambda: None)
    monkeypatch.setattr(cli, "_capture_wait", lambda: None)
    assert runner.invoke(app, ["init", "acme"]).exit_code == EXIT_OK
    site = FakeSite({"/home": Page(subrequests=[("GET", ORIGIN + "/static/app.js", "script", None),
                                                ("GET", "https://api.target.com/v1/me", "fetch", None)])},
                    {"/v1/me": {"id": 1}}, scripts={"/static/app.js": BUNDLE})
    monkeypatch.setattr(cli, "_capture_browser", lambda guard, *a: FakeBrowser(site, guard))
    r = runner.invoke(app, ["capture", "-p", "acme", "--role", "A", "--start-url", ORIGIN + "/home", "--no-login"])
    assert r.exit_code == EXIT_OK, r.output
    assert "js: 1 scripts mined in memory (0 over the size cap), 3 API path references, 1 GraphQL operations; " \
           "facts saved" in r.output
    cov = json.loads((tmp_path / ".trafficdiff/capture/acme/A/coverage.json").read_text(encoding="utf-8"))
    assert cov["js"] == {"scripts_mined": 1, "skipped_oversize": 0, "endpoint_refs": 3, "graphql_operations": 1,
                         "saved": "saved"}
    conn = connect(tmp_path / ".trafficdiff" / "trafficdiff.db")
    repo = Repository(conn)
    (row,) = repo.list_script_facts(1)
    assert (row.role_label, row.host, row.script_route, row.source) == ("A", "app.target.com", "/static/app.js",
                                                                         "capture")
    paths = [c.path for c in repo.list_captures(1)]
    conn.close()
    assert not any(p.endswith(".js") for p in paths)  # the script never became a capture row
    blobs = [r.output.encode(), (tmp_path / ".trafficdiff" / "trafficdiff.db").read_bytes()]
    blobs += [f.read_bytes() for f in (tmp_path / ".trafficdiff" / "capture").rglob("*") if f.is_file()]
    for blob in blobs:
        for c in CANARIES:
            assert c.encode() not in blob, c
