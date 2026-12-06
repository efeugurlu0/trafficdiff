"""v1.3 JS bundle miner: value-free facts, false-positive control, caps (pure, offline)."""

from __future__ import annotations

import json
import time

import pytest

from trafficdiff.passive import js_miner as J
from trafficdiff.passive.js_miner import MinerSettings, merge_facts, mine_response, mine_text, normalize_endpoint

S = MinerSettings(in_scope=lambda netloc: netloc == "target.com" or netloc.endswith(".target.com"))
AWS = "AKIAZ7Q2XKPL4MNB8RTY"
STRIPE = "sk_live_4eC39HqLyjWDarjtT1zdp7dcQ9"
GHP = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
SLACK = "xoxb-2048-4096-Zq8Lm3Np5Rt7Vx9Bc1De"
SENDGRID = "SG.aB3dE5fG7hJ9kL1mN3pQ5r.Zq8Lm3Np5Rt7Vx9Bc1De3Fg5Hj7Kl9Mn1Pq3Rs5Tu"
BEARER = "Zq8Lm3Np5Rt7Vx9Bc1De3Fg5Hj7Kl9"
PEM_BODY = "MIIEowIBAAKCAQEAq7BFUpkGp3+LQmlQ9Zk2p8dJLxT5kWm4nQ"


def paths(text: str) -> list[str]:
    return [e.get("host", "") + e["path"] for e in mine_text(text, S).get("endpoints", [])]


# --- endpoints ---------------------------------------------------------------------------------

@pytest.mark.parametrize("literal,expected", [
    ("/api/v2/users", "/api/v2/users"),
    ("/api/v2/users/", "/api/v2/users"),
    ("/api/v1/orders/${orderId}/items", "/api/v1/orders/{id}/items"),
    ("/api/:userId/settings", "/api/{id}/settings"),
    ("/api/users/{userId}", "/api/users/{id}"),
    ("/api/users/12345/profile", "/api/users/{id}/profile"),
    ("/api/x/3f9a8b7c6d5e4f21aa", "/api/x/{id}"),
    ("/api/search?q=foo&page=2", "/api/search"),
    ("/admin/impersonate", "/admin/impersonate"),
    ("/graphql", "/graphql"),
    ("/api/admin", "/api/admin"),
    ("/internal/flags", "/internal/flags"),
    ("/v3/billing/payouts", "/v3/billing/payouts"),
    ("https://api.target.com/internal/debug", "api.target.com/internal/debug"),
])
def test_api_paths_are_templated(literal: str, expected: str) -> None:
    assert paths(f'fetch("{literal}")') == [expected]


@pytest.mark.parametrize("literal", [
    "/api", "/api/v1/", "/api/v1", "/static/app.js", "/api/app.js", "/assets/logo.png", "/about/team",
    "/api/u/john@example.test", "/api/(.*)", "/api/*", "/api/a b", "/api//x", "/home",
    "https://www.google-analytics.com/api/collect", "https://target.com.evil.test/api/x",
    "/api/users/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln",
    "/api/" + "/".join(["a"] * 14),
])
def test_non_api_static_regex_and_value_literals_are_rejected(literal: str) -> None:
    assert paths(f'x("{literal}")') == []


def test_only_string_literals_count_and_all_quote_styles_work() -> None:
    text = "a = /api/v1/regex/; b = '/api/v1/single'; c = `/api/v1/tick`; d = \"/api/v1/double\"; // /api/v1/comment"
    assert paths(text) == ["/api/v1/double", "/api/v1/single", "/api/v1/tick"]


def test_extra_prefixes_from_config() -> None:
    s = MinerSettings(extra_prefixes=frozenset({"svc2"}))
    assert normalize_endpoint("/svc2/accounts", s) == ("", "/svc2/accounts")
    assert normalize_endpoint("/svc2/accounts", MinerSettings()) is None


def test_endpoint_cap_and_literal_cap() -> None:
    many = ";".join(f'"/api/res{i}/list"' for i in range(500))
    assert len(mine_text(many, S)["endpoints"]) == J.MAX_ENDPOINTS
    noise = ";".join('"/x/y"' for _ in range(J.MAX_LITERALS)) + ';"/api/late/one"'
    out = mine_text(noise, S)
    assert out.get("capped") is True and "endpoints" not in out


# --- secrets -----------------------------------------------------------------------------------

def test_every_secret_pattern_is_named_never_valued() -> None:
    basic = "dXNlcjpwYXNzd29yZDEyMw=="  # user:password123
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqc2NhbmFyeSJ9.c2lnbmF0dXJlLWpz"
    text = (f'const a="{AWS}",s="{STRIPE}",g="{GHP}",sl="{SLACK}",sg="{SENDGRID}";'
            f'h={{Authorization:"Bearer {BEARER}"}};b="Basic {basic}";j="{jwt}";'
            f'k="-----BEGIN RSA PRIVATE KEY-----\\n{PEM_BODY}\\n";w="https://hooks.slack.com/services/'
            f'T0ABCDEF1/B0ABCDEF2/Zq8Lm3Np5Rt7Vx9Bc1De3Fg5";m="AIzaSyZq8Lm3Np5Rt7Vx9Bc1De3Fg5Hj7Kl9Mn1"')
    out = mine_text(text, S)
    assert {s["pattern"] for s in out["secrets"]} == {
        "aws_access_key_id", "stripe_secret_key", "github_token", "slack_token", "sendgrid_key",
        "hardcoded_bearer", "hardcoded_basic", "jwt_literal", "private_key_block", "slack_webhook",
        "google_api_key"}
    blob = json.dumps(out)
    for value in (AWS, STRIPE, GHP, SLACK, SENDGRID, BEARER, basic, jwt, PEM_BODY, "AKIA", "sk_live", "ghp_"):
        assert value not in blob


@pytest.mark.parametrize("text", [
    'k="AKIAIOSFODNN7EXAMPLE"',                       # AWS documentation key
    'k="sk_test_4eC39HqLyjWDarjtT1zdp7dc"',           # test key
    'k="pk_live_4eC39HqLyjWDarjtT1zdp7dc"',           # publishable key
    'k="sk_live_xxxxxxxxxxxxxxxxxxxxxxxx"',           # placeholder
    'k="ghp_YOUR_TOKEN_HERE_aaaaaaaaaaaaaaaaaaaaaaaa"',
    'h="Bearer " + token',                            # dynamic header
    'h="Bearer <ACCESS_TOKEN_PLACEHOLDER_VALUE>"',
    'h="Basic notbase64!!!!!!!!"',
    'p="-----BEGIN PRIVATE KEY-----"',                # PEM parser constant, no key body
])
def test_secret_false_positives_are_suppressed(text: str) -> None:
    assert "secrets" not in mine_text(text, S)


# --- GraphQL and flags ----------------------------------------------------------------------------

def test_graphql_document_ast_and_operation_name_forms() -> None:
    text = ('const a=gql`mutation DeleteUser($id: ID!) { deleteUser(id: $id) }`;'
            'const b={kind:"Document",definitions:[{kind:"OperationDefinition",operation:"query",'
            'name:{kind:"Name",value:"GetOrders"}}]};'
            "c({operationName:'ExportReport'}); d('query string(x)')")
    assert mine_text(text, S)["graphql"] == [
        {"name": "DeleteUser", "type": "mutation"}, {"name": "ExportReport", "type": "unknown"},
        {"name": "GetOrders", "type": "query"}]


def test_feature_flags_from_sdk_shapes_only() -> None:
    text = ('if(isFeatureEnabled("beta_admin_panel")){}; ld.variation("new-billing", false);'
            'flags.newCheckout; flags.length; flags["staff-tools"]; arr.filter(x); re.flags.global')
    assert mine_text(text, S)["flags"] == ["beta_admin_panel", "new-billing", "newCheckout", "staff-tools"]


# --- responses, caps, merge ------------------------------------------------------------------------

def test_mine_response_script_html_and_skips() -> None:
    js = '"/api/v1/hidden/thing"'
    rec = mine_response("https://app.target.com/static/js/main.3f9a8b7c6d5e4f21.js?v=7", "app.target.com", 200,
                        "application/javascript", js, S)
    assert rec is not None and rec.route == "/static/js/main.{hash}.js?v"
    assert rec.facts["endpoints"] == [{"path": "/api/v1/hidden/thing"}]
    html = (f'<html><script src="/x.js"></script><script type="application/ld+json">{{"u":"/api/v1/ld"}}</script>'
            f'<script>window.cfg={{api:"/api/v1/inline/cfg",k:"{AWS}"}}</script></html>')
    rec = mine_response("https://app.target.com/dashboard/42", "app.target.com", 200, "text/html", html, S)
    assert rec is not None and rec.route == "/dashboard/{id}#inline"
    assert rec.facts == {"endpoints": [{"path": "/api/v1/inline/cfg"}],
                         "secrets": [{"pattern": "aws_access_key_id", "count": 1}]}
    assert mine_response("https://app.target.com/p", "app.target.com", 200, "text/html", "<p>no script</p>", S) is None
    assert mine_response("https://app.target.com/a.js", "app.target.com", 404, "text/javascript", js, S) is None
    assert mine_response("https://app.target.com/a.js.map", "app.target.com", 200, "application/json", js, S) is None
    assert mine_response("https://app.target.com/a.css", "app.target.com", 200, "text/css", js, S) is None
    assert mine_response("https://app.target.com/a.js", "h", 200, "text/javascript", js,
                         MinerSettings(enabled=False)) is None


def test_oversize_script_is_skipped_and_counted() -> None:
    s = MinerSettings(max_bytes=1024)
    rec = mine_response("https://h/app.js", "h", 200, "text/javascript", '"/api/v1/x/y"' + " " * 2000, s)
    assert rec is not None and rec.facts == {"skipped": "oversize"}


def test_adversarial_minified_blob_is_bounded() -> None:
    blobs = ['"/api/' + "a/" * 900_000 + '"', "`" * 2_000_000, '"' + "/api/x" * 300_000,
             "Bearer " * 250_000, "query " * 300_000]
    for blob in blobs:
        start = time.perf_counter()
        mine_text(blob, S)
        assert time.perf_counter() - start < 5.0


def test_merge_is_a_union() -> None:
    a = {"endpoints": [{"path": "/api/a/b"}], "secrets": [{"pattern": "github_token", "count": 1}],
         "graphql": [{"name": "X", "type": "unknown"}], "flags": ["f1"]}
    b = {"endpoints": [{"path": "/api/c/d"}], "secrets": [{"pattern": "github_token", "count": 3}],
         "graphql": [{"name": "X", "type": "mutation"}], "flags": ["f2"], "capped": True}
    assert merge_facts(a, b) == {
        "endpoints": [{"path": "/api/a/b"}, {"path": "/api/c/d"}], "secrets": [{"pattern": "github_token", "count": 3}],
        "graphql": [{"name": "X", "type": "mutation"}], "flags": ["f1", "f2"], "capped": True}
    assert merge_facts({}, {"skipped": "oversize"}) == {"skipped": "oversize"}


def test_mine_response_never_raises() -> None:
    assert mine_response("http://[bad", "h", 200, "text/javascript", '"/api/x/y"', S) is None
