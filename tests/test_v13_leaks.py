"""v1.3 zero-leak suite: canary secrets, emails, user IDs and tokens planted in JS bundles, inline
scripts, multipart file names, XML bodies, OAuth / SAML parameters, GraphQL and renderer inputs must
never reach SQLite, script facts, or any status / export / show / report output."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from passive_scenario import ROOT, har_entry
from trafficdiff.cli import EXIT_OK, app

runner = CliRunner()
HOST = "app.target.com"
C = {
    "aws": "AKIAQ3V7ZK2M9XL4WPRT",
    "stripe": "sk_live_Zq13StripeCanary9xLm3Np5Rt7",
    "ghp": "ghp_Zq13GithubCanary9xLm3Np5Rt7Vx9Bc1De3Fg",
    "bearer": "Zq13BearerCanary9xLm3Np5Rt7Vx9",
    "email": "v13.canary.person@example.test",
    "user_id": "73196542817",
    "file": "Zq13-Passport-Scan-Canary",
    "xml": "Zq13XmlBodyCanary",
    "state": "Zq13OauthStateCanary9xLm",
    "redirect": "zq13-redirect-canary.test",
    "saml": "Zq13SamlCanaryPayload",
    "render": "zq13-render-canary.test",
    "gql_arg": "Zq13GraphqlArgCanary",
}
BUNDLE = (f'const k="{C["aws"]}",s="{C["stripe"]}",g="{C["ghp"]}";h={{Authorization:"Bearer {C["bearer"]}"}};'
          f'fetch("/api/v1/admin/users/{C["user_id"]}/impersonate");fetch("/api/v1/u/{C["email"]}");'
          'fetch(`/api/v1/internal/exports/${id}`);gql`mutation DeleteTenant($id: ID!) { del(id: $id) }`;'
          'if(isFeatureEnabled("staff_override")){}')
B = "----zq13"


def _entries() -> list[dict[str, Any]]:
    mp = (f"--{B}\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"{C['file']}.svg\"\r\n"
          f"Content-Type: image/svg+xml\r\n\r\n<svg>{C['email']}</svg>\r\n--{B}--\r\n")
    return [
        har_entry("GET", f"https://{HOST}/static/js/app.js", 200, "application/javascript", BUNDLE),
        har_entry("GET", f"https://{HOST}/home", 200, "text/html",
                  f'<html><script>window.cfg={{key:"{C["aws"]}",api:"/api/v1/internal/cfg",me:"{C["email"]}"}}'
                  "</script></html>"),
        har_entry("POST", f"https://{HOST}/api/v1/documents/upload", 201, "application/json", '{"ok":true}',
                  post=(f"multipart/form-data; boundary={B}", mp)),
        har_entry("POST", f"https://{HOST}/api/v1/import/xml", 200, "application/json", '{"ok":true}',
                  post=("application/xml", f'<?xml version="1.0"?><!DOCTYPE a><a>{C["xml"]} {C["user_id"]}</a>')),
        har_entry("GET", f"https://{HOST}/oauth/authorize?client_id=web&response_type=token&redirect_uri="
                  f"http%3A%2F%2F{C['redirect']}%2Fcb", 302, "text/html", "",
                  resp_headers=[("Location", f"http://{C['redirect']}/cb#access_token={C['bearer']}")]),
        har_entry("POST", f"https://{HOST}/saml/acs", 302, "text/html", "",
                  post=("application/x-www-form-urlencoded", f"SAMLResponse={C['saml']}&RelayState=%2Fhome")),
        har_entry("POST", f"https://{HOST}/graphql", 200, "application/json",
                  json.dumps({"data": {"__schema": {"types": [{"name": C["gql_arg"]}]}}}),
                  post=("application/json", json.dumps({"query": "query IntrospectionQuery { __schema { types "
                                                                 "{ name } } }", "variables": {"x": C["gql_arg"]}}))),
        har_entry("POST", f"https://{HOST}/api/v1/pdf/render", 200, "application/json", '{"ok":true}',
                  post=("application/json", json.dumps({"page": f"https://{C['render']}/{C['user_id']}",
                                                        "body_html": f"<p>{C['email']}</p>"}))),
    ]


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cfg = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))
    cfg["scope"]["allowed_hosts"] = ["target.com", "*.target.com"]
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    (tmp_path / "a.har").write_text(json.dumps({"log": {"version": "1.2", "creator": {"name": "t", "version": "1"},
                                                        "entries": _entries()}}), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    for args in (("init", "demo"), ("import", "a.har", "-p", "demo", "-l", "A")):
        r = runner.invoke(app, list(args))
        assert r.exit_code == EXIT_OK, r.output
    return tmp_path


SECRETS = ("aws", "stripe", "ghp", "bearer", "email")      # never anywhere (SQLite included)
VALUES = tuple(C)                                           # never in facts or any output


def test_no_canary_reaches_sqlite_facts_or_outputs(ws: Path) -> None:
    raw = (ws / ".trafficdiff" / "trafficdiff.db").read_bytes()
    for k in SECRETS:
        assert C[k].encode() not in raw, k
    import sqlite3
    conn = sqlite3.connect(ws / ".trafficdiff" / "trafficdiff.db")
    facts = json.dumps([r[0] for r in conn.execute("SELECT facts FROM script_facts")] +
                       [r[0] for r in conn.execute("SELECT passive_facts FROM captures")])
    conn.close()
    for k in VALUES:
        assert C[k] not in facts, k
    outputs: dict[str, str] = {}
    for args in (("status", "-p", "demo"), ("status", "-p", "demo", "--json", "--min-confidence", "low"),
                 ("export", "-p", "demo", "--profile", "claude", "--min-confidence", "low", "--limit", "200"),
                 ("export", "-p", "demo", "--profile", "claude", "-f", "json", "--min-confidence", "low",
                  "--limit", "200")):
        r = runner.invoke(app, list(args))
        assert r.exit_code == EXIT_OK, r.output
        outputs[" ".join(args)] = r.stdout
    brief = json.loads(outputs[list(outputs)[-1]])
    types = {f["finding_type"] for f in brief["findings"]}
    assert types >= {"js_hidden_endpoint", "js_secret_pattern", "js_graphql_operation", "js_feature_flag",
                     "upload_or_import_sink", "xml_xxe_surface", "oauth_sso_surface", "graphql_surface",
                     "ssrf_renderer_sink"}
    for f in brief["findings"]:
        fid = f["finding_id"]
        for args in (("show", fid, "-p", "demo"), ("show", fid, "-p", "demo", "--json"),
                     ("report", fid, "-p", "demo"), ("report", fid, "-p", "demo", "--json")):
            r = runner.invoke(app, list(args))
            assert r.exit_code == EXIT_OK, (args, r.output)
            outputs[" ".join(args)] = r.stdout
    for label, text in outputs.items():
        for k in VALUES:
            assert C[k] not in text, (label, k)
        assert "eyJ" not in text and "AKIA" not in text, label
