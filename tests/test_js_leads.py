"""v1.3 JS leads: hidden endpoints, secret patterns, unseen GraphQL operations and feature flags,
through the analyst workflow (status / export / show / mark-reviewed), with zero value leaks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from passive_scenario import ROOT, har_entry
from trafficdiff.cli import EXIT_OK, EXIT_USAGE, app
from trafficdiff.passive import rules as R
from trafficdiff.passive.engine import PassiveSettings, passive_findings
from trafficdiff.storage import ScriptFactsRow

runner = CliRunner()
HOST = "app.target.com"
AWS = "AKIAZ7Q2XKPL4MNB8RTY"
TOKEN = "Zq8Lm3Np5Rt7Vx9Bc1De3Fg5Hj7Kl9"
EMAIL = "lead.canary@example.test"
BUNDLE = ('fetch("/api/v1/orders");fetch("/api/v1/admin/impersonate");fetch(`/api/v1/users/${id}/export`);'
          'fetch("/api/v1/reports/summary");'
          f'const k="{AWS}";h={{Authorization:"Bearer {TOKEN}"}};m="{EMAIL}";'
          'gql`mutation PromoteUser($id: ID!) { promote(id: $id) }`;gql`query ListOrders { orders { id } }`;'
          'gql`mutation UpdateNickname($n: String!) { nick(n: $n) }`;gql`query AuditTrail { logs { id } }`;'
          'if(isFeatureEnabled("internal_debug_panel")){};if(useFlag("new_cart")){}')
SECRETS = (AWS, TOKEN, EMAIL)


def _script(facts: dict, role: str = "A", route: str = "/static/app.js", host: str = HOST) -> ScriptFactsRow:
    return ScriptFactsRow(1, 1, role, host, route, "import", facts, 1)


def test_hidden_endpoint_is_path_only_and_tiered() -> None:
    from passive_scenario import exchange, row
    seen = row(exchange(url="https://api.target.com/api/v1/orders"))
    sc = _script({"endpoints": [{"path": "/api/v1/orders"}, {"path": "/api/v1/admin/impersonate"},
                                {"path": "/api/v1/reports/summary"}]})
    got = {(f.finding_type, f.name): (f.confidence, f.endpoint, f.method)
           for f in passive_findings([seen], scripts=[sc]).findings}
    assert got == {
        (R.JS_HIDDEN_ENDPOINT, "/api/v1/admin/impersonate"): ("high", f"{HOST}/api/v1/admin/impersonate", "*"),
        (R.JS_HIDDEN_ENDPOINT, "/api/v1/reports/summary"): ("medium", f"{HOST}/api/v1/reports/summary", "*")}


def test_js_ignore_paths_and_dedup_across_roles() -> None:
    a = _script({"endpoints": [{"path": "/api/v1/admin/x"}]}, role="A")
    b = _script({"endpoints": [{"path": "/api/v1/admin/x"}]}, role="B", route="/static/other.js")
    (f,) = passive_findings([], scripts=[a, b]).findings
    assert f.roles == ("A", "B") and f.evidence["script"] == ["/static/app.js", "/static/other.js"]
    assert passive_findings([], PassiveSettings(js_ignore_paths=("/api/v1/admin/*",)), [a, b]).findings == ()


def test_secret_graphql_and_flag_leads() -> None:
    from passive_scenario import exchange, row
    seen = row(exchange("POST", f"https://{HOST}/graphql", req_body=json.dumps({"query": "query ListOrders { x }"}),
                        req_mime="application/json"))
    sc = _script({"secrets": [{"pattern": "aws_access_key_id", "count": 1}, {"pattern": "google_api_key",
                                                                           "count": 2}],
                  "graphql": [{"name": "PromoteUser", "type": "mutation"}, {"name": "UpdateNickname",
                                                                          "type": "mutation"},
                              {"name": "AuditTrail", "type": "query"}],
                  "flags": ["internal_debug_panel", "new_cart"]})
    res = passive_findings([seen], scripts=[sc]).findings
    got = {(f.finding_type, f.name): (f.confidence, f.category) for f in res}
    assert got == {
        (R.JS_SECRET, "secret:aws_access_key_id"): ("high", "exposure"),
        (R.JS_SECRET, "secret:google_api_key"): ("low", "exposure"),
        (R.JS_GRAPHQL_OPERATION, "mutation:PromoteUser"): ("high", "js"),
        (R.JS_GRAPHQL_OPERATION, "mutation:UpdateNickname"): ("medium", "js"),
        (R.JS_GRAPHQL_OPERATION, "query:AuditTrail"): ("low", "js"),
        (R.JS_FEATURE_FLAG, "flag:internal_debug_panel"): ("medium", "js"),
        (R.JS_FEATURE_FLAG, "flag:new_cart"): ("low", "js")}
    assert all(f.review_priority in ("R2", "R3") for f in res)


# --- CLI workflow ---------------------------------------------------------------------------------

def run(*args: str) -> Any:
    return runner.invoke(app, list(args))


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cfg = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))
    cfg["scope"]["allowed_hosts"] = ["target.com", "*.target.com"]
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    entries = [
        har_entry("GET", f"https://{HOST}/static/app.js", 200, "application/javascript", BUNDLE),
        har_entry("GET", "https://api.target.com/api/v1/orders", 200, "application/json", '{"items": []}'),
        har_entry("POST", f"https://{HOST}/graphql", 200, "application/json", '{"data": {"orders": []}}',
                  post=("application/json", json.dumps({"operationName": "ListOrders",
                                                        "query": "query ListOrders { orders { id } }"}))),
    ]
    (tmp_path / "a.har").write_text(json.dumps({"log": {"version": "1.2", "creator": {"name": "t", "version": "1"},
                                                        "entries": entries}}), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    for args in (("init", "demo"), ("import", "a.har", "-p", "demo", "-l", "A")):
        r = run(*args)
        assert r.exit_code == EXIT_OK, r.output
    return tmp_path


def _clean(label: str, text: str) -> None:
    for s in SECRETS:
        assert s not in text, (label, s)
    assert "eyJ" not in text and "AKIA" not in text, label


def test_status_and_category_filters(ws: Path) -> None:
    r = run("status", "-p", "demo", "--json")
    st = json.loads(r.stdout)
    assert st["by_category"]["js"]["total"] == 6 and st["by_category"]["exposure"]["total"] == 2
    js = json.loads(run("status", "-p", "demo", "--json", "--category", "js").stdout)
    assert set(js["by_category"]) >= {"js"} and js["findings"]["total"] == 6
    bad = run("status", "-p", "demo", "--category", "nope")
    assert bad.exit_code == EXIT_USAGE and "surface|js|all" in bad.output
    _clean("status", r.stdout)


def test_export_show_and_triage(ws: Path) -> None:
    r = run("export", "-p", "demo", "--profile", "claude", "-f", "json", "--category", "js,exposure",
            "--min-confidence", "low")
    assert r.exit_code == EXIT_OK, r.output
    brief = json.loads(r.stdout)
    types = {f["finding_type"] for f in brief["findings"]}
    assert types == {R.JS_HIDDEN_ENDPOINT, R.JS_SECRET, R.JS_GRAPHQL_OPERATION, R.JS_FEATURE_FLAG}
    hidden = [f for f in brief["findings"] if f["finding_type"] == R.JS_HIDDEN_ENDPOINT]
    assert {f["name"] for f in hidden} == {"/api/v1/admin/impersonate", "/api/v1/users/{id}/export",
                                           "/api/v1/reports/summary"}
    assert not [f for f in brief["findings"] if f["name"] in ("query:ListOrders",)]  # observed op
    _clean("export", r.stdout)
    fid = next(f["finding_id"] for f in hidden if f["name"] == "/api/v1/admin/impersonate")
    show = run("show", fid, "-p", "demo")
    assert show.exit_code == EXIT_OK, show.output
    assert "js_hidden_endpoint (js)" in show.stdout and "script: /static/app.js" in show.stdout
    assert f"https://{HOST}/api/v1/admin/impersonate" in show.stdout
    _clean("show", show.stdout)
    assert run("mark-reviewed", fid, "-p", "demo").exit_code == EXIT_OK
    st = json.loads(run("status", "-p", "demo", "--json").stdout)
    assert st["by_category"]["js"]["unreviewed"] == 5
