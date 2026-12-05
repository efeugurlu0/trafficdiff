"""v1.1 capture: denylist, route normalization and scope policy (pure, offline)."""

from __future__ import annotations

import pytest
from capture_fakes import ORIGIN, rules

from trafficdiff.capture.denylist import DEFAULT_DENY_WORDS, Denylist
from trafficdiff.capture.policy import (
    MAX_REDIRECT_HOPS,
    Phase,
    decide,
    decide_redirect,
    graphql_body_is_read,
    graphql_document_is_read,
    graphql_get_is_mutation,
    redirect_method,
)
from trafficdiff.capture.routes import has_parameters, normalize_route, path_allowed, route_parameters

E = Phase.EXPLORE
L = Phase.LOGIN


# --- denylist ------------------------------------------------------------------------------

def test_default_words_are_the_spec_list():
    assert set(DEFAULT_DENY_WORDS) == {"logout", "signout", "sign-out", "delete", "remove", "destroy",
                                       "cancel", "revoke", "deactivate", "unsubscribe", "reset"}


@pytest.mark.parametrize("text,word", [
    ("Log out", "logout"), ("LOGOUT", "logout"), ("Sign out", "signout"), ("sign-out", "signout"),
    ("SignOut", "signout"), ("deleteAccount", "delete"), ("Remove item", "remove"), ("removed", "remove"),
    ("Destroy session", "destroy"), ("cancel_subscription", "cancel"), ("Revoke token", "revoke"),
    ("Deactivate", "deactivate"), ("unsubscribe", "unsubscribe"), ("resetPassword", "reset"),
    ("password-reset", "reset"), ("Deleting", "delete"),
])
def test_denylist_matches_words(text, word):
    assert Denylist().match_text(text) == word


@pytest.mark.parametrize("text", [
    "Orders", "cancellation-policy", "presets", "Removal guide", "Settings", "/api/users", "deletion-log",
    "", "Resettlement",
])
def test_denylist_does_not_substring_match(text):
    assert Denylist().match_text(text) is None


def test_denylist_url_checks_path_query_fragment_but_not_host():
    d = Denylist()
    assert d.match_url("https://app.target.com/account/logout").word == "logout"
    assert d.match_url("https://app.target.com/a?action=delete").word == "delete"
    assert d.match_url("https://app.target.com/#/settings/revoke").word == "revoke"
    assert d.match_url("https://app.target.com/a%2Fsign%2Dout").word == "signout"
    assert d.match_url("https://logout.target.com/home") is None


def test_denylist_fields_report_which_field_matched():
    d = Denylist()
    hit = d.match_fields({"url": "https://app.target.com/x", "text": "Profile", "aria": "Sign out of account"})
    assert (hit.word, hit.field) == ("signout", "aria")
    hit = d.match_fields({"url": "https://app.target.com/x", "intent": "Delete forever"})
    assert (hit.word, hit.field) == ("delete", "intent")
    assert d.match_fields({"url": "https://app.target.com/x", "text": "Profile"}) is None


def test_extra_deny_words_extend_never_shrink():
    d = Denylist(["archive"])
    assert d.match_text("Archive project") == "archive"
    assert d.match_text("logout") == "logout"


# --- routes --------------------------------------------------------------------------------

def test_routes_are_value_free():
    assert normalize_route("https://h.com/orders/123?tab=a&id=9") == "/orders/{id}?id,tab"
    assert normalize_route("https://h.com/u/john@example.com/order-123456") == "/u/{id}/{id}"
    assert normalize_route("https://h.com/f/" + "a" * 30) == "/f/{id}"
    assert normalize_route("https://h.com/docs/getting-started") == "/docs/getting-started"
    assert normalize_route("https://h.com/app#/orders/77?x=1") == "/app#/orders/{id}"
    assert normalize_route("https://h.com/page#section-2") == "/page"
    assert normalize_route("mailto:a@b.c") is None
    assert normalize_route("javascript:void(0)") is None


def test_route_parameters_and_flags():
    p = route_parameters("/orgs/{id}/users/{id}?page#/x/{id}")
    assert p == {"route": "/orgs/{id}/users/{id}?page#/x/{id}", "path_params": [1, 3], "query_keys": ["page"],
                 "fragment_params": [1]}
    assert has_parameters("/a/{id}") and not has_parameters("/a/b")


def test_path_prefixes_respect_segment_boundaries():
    assert path_allowed("/app/x", ["/app"], [])
    assert path_allowed("/app", ["/app"], [])
    assert not path_allowed("/apple", ["/app"], [])
    assert not path_allowed("/app/admin/x", ["/app"], ["/app/admin"])
    assert path_allowed("/anything", [], [])


# --- scope policy --------------------------------------------------------------------------

def test_navigation_same_origin_only():
    r = rules()
    assert decide(r, E, "GET", ORIGIN + "/orders", "document", True).allowed
    for url in ("https://api.target.com/x", "http://app.target.com/x", "https://app.target.com:8443/x",
                "https://evil.com/", "https://app.target.com.evil.com/", "https://user:pw@app.target.com/"):
        d = decide(r, E, "GET", url, "document", True)
        assert not d.allowed and d.reason == "out_of_scope_navigation", url


def test_navigation_path_rules():
    r = rules(allow_paths=("/app",), deny_paths=("/app/admin",))
    assert decide(r, E, "GET", ORIGIN + "/app/x", "document", True).allowed
    assert not decide(r, E, "GET", ORIGIN + "/other", "document", True).allowed
    assert not decide(r, E, "GET", ORIGIN + "/app/admin/users", "document", True).allowed


@pytest.mark.parametrize("rtype", ["xhr", "fetch", "other", "ping"])
def test_api_calls_must_match_scope_hosts(rtype):
    r = rules()
    assert decide(r, E, "GET", "https://api.target.com/v1/me", rtype, False).allowed
    d = decide(r, E, "GET", "https://tracker.example.net/collect", rtype, False)
    assert not d.allowed and d.reason == "out_of_scope_request"
    assert not decide(r, E, "GET", "https://target.com.evil.io/x", rtype, False).allowed


def test_api_calls_are_fetched_and_recorded():
    d = decide(rules(), E, "GET", "https://api.target.com/v1/me", "fetch", False)
    assert d.allowed and d.record and d.fetch


@pytest.mark.parametrize("rtype", ["websocket", "eventsource"])
def test_streams_blocked_by_default(rtype):
    assert not decide(rules(), E, "GET", ORIGIN + "/live", rtype, False).allowed
    ok = decide(rules(allow_websockets=True), E, "GET", ORIGIN + "/live", rtype, False)
    assert ok.allowed and not ok.record and not ok.fetch
    assert not decide(rules(allow_websockets=True), E, "GET", "https://evil.com/live", rtype, False).allowed


@pytest.mark.parametrize("rtype", ["script", "stylesheet", "font", "image"])
def test_third_party_assets_allowed_but_never_recorded(rtype):
    d = decide(rules(), E, "GET", "https://cdn.example.net/app.js", rtype, False)
    assert d.allowed and not d.record and not d.fetch
    s = decide(rules(strict_assets=True), E, "GET", "https://cdn.example.net/app.js", rtype, False)
    assert not s.allowed and s.reason == "strict_assets"


def test_same_origin_assets_excluded_unless_record_assets():
    d = decide(rules(), E, "GET", ORIGIN + "/static/app.js", "script", False)
    assert d.allowed and not d.record and d.fetch  # fetched so redirects are checked per hop
    d = decide(rules(record_assets=True), E, "GET", ORIGIN + "/static/app.js", "script", False)
    assert d.allowed and d.record and d.fetch
    d = decide(rules(record_assets=True), E, "GET", "https://cdn.example.net/app.js", "script", False)
    assert d.allowed and not d.record


def test_strict_assets_fetches_in_scope_assets_for_per_hop_checks():
    d = decide(rules(strict_assets=True), E, "GET", ORIGIN + "/static/app.js", "script", False)
    assert d.allowed and d.fetch and not d.record


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_mutations_blocked_by_default(method):
    d = decide(rules(), E, method, "https://api.target.com/v1/items", "fetch", False, "{}")
    assert not d.allowed and d.reason == f"method:{method}"
    assert decide(rules(allow_mutations=True), E, method, "https://api.target.com/v1/items", "fetch", False).allowed


def test_unusual_methods_blocked():
    assert not decide(rules(allow_mutations=True), E, "TRACE", ORIGIN + "/x", "fetch", False).allowed
    assert decide(rules(), E, "HEAD", ORIGIN + "/x", "fetch", False).allowed


def test_get_is_not_automatically_safe():
    d = decide(rules(), E, "GET", ORIGIN + "/account/logout", "document", True)
    assert not d.allowed and d.reason == "denylist:logout"
    d = decide(rules(), E, "GET", "https://api.target.com/v1/tokens/revoke?id=1", "xhr", False)
    assert not d.allowed and d.reason == "denylist:revoke"


def test_graphql_reads_opt_in_queries_only():
    q = '{"query": "query Me { me { id } }"}'
    m = '{"query": "mutation Del { deleteMe }"}'
    url = "https://api.target.com/graphql"
    assert not decide(rules(), E, "POST", url, "fetch", False, q).allowed
    r = rules(allow_graphql_reads=True)
    assert decide(r, E, "POST", url, "fetch", False, q).allowed
    assert not decide(r, E, "POST", url, "fetch", False, m).allowed
    assert not decide(r, E, "POST", url, "fetch", False, '{"query": "subscription S { a }"}').allowed
    assert not decide(r, E, "POST", url, "fetch", False, '{"extensions": {"persistedQuery": {}}}').allowed
    assert not decide(r, E, "PUT", url, "fetch", False, q).allowed
    assert not decide(r, E, "POST", url, "fetch", False, "user=a").allowed


@pytest.mark.parametrize("doc,ok", [
    ("{ me { id } }", True), ("query A { a }", True), ("query A($x: Int) @live { a(x: $x) }", True),
    ("fragment F on U { id } query Q { ...F }", True), ('query A { a(s: "mutation") }', True),
    ("# mutation\nquery { a }", True), ("mutation M { a }", False), ("query A { a } mutation B { b }", False),
    ("subscription S { a }", False), ("fragment F on U { id }", False), ("garbage", False), ("{ a", False),
])
def test_graphql_document_classifier(doc, ok):
    assert graphql_document_is_read(doc) is ok


def test_graphql_batches_and_gets():
    assert graphql_body_is_read('[{"query": "{ a }"}, {"query": "query B { b }"}]')
    assert not graphql_body_is_read('[{"query": "{ a }"}, {"query": "mutation B { b }"}]')
    assert graphql_get_is_mutation("https://h.com/graphql?query=mutation%20X%7Ba%7D")
    assert not graphql_get_is_mutation("https://h.com/graphql?query=%7Ba%7D")
    d = decide(rules(), E, "GET", "https://api.target.com/graphql?query=mutation%20X%7Ba%7D", "fetch", False)
    assert not d.allowed and d.reason == "graphql_mutation"


def test_login_phase_allows_posts_and_login_hosts_but_records_nothing():
    r = rules(login_hosts=["auth.idp.com"])
    d = decide(r, L, "POST", ORIGIN + "/login", "document", True, "user=a&pass=b")
    assert d.allowed and not d.record
    assert decide(r, L, "GET", "https://auth.idp.com/authorize", "document", True).allowed
    assert decide(r, L, "POST", "https://auth.idp.com/token", "fetch", False).allowed
    assert not decide(r, E, "GET", "https://auth.idp.com/authorize", "document", True).allowed
    assert not decide(r, L, "GET", "https://evil.com/", "document", True).allowed


def test_redirect_hops_are_rechecked():
    r = rules()
    assert decide_redirect(r, E, 302, "GET", ORIGIN + "/next", "document", True, 0).allowed
    d = decide_redirect(r, E, 302, "GET", "https://evil.com/", "document", True, 0)
    assert not d.allowed and d.reason == "redirect:out_of_scope_navigation"
    d = decide_redirect(r, E, 302, "GET", ORIGIN + "/logout", "document", True, 0)
    assert d.reason == "redirect:denylist:logout"
    d = decide_redirect(r, E, 302, "GET", ORIGIN + "/next", "document", True, MAX_REDIRECT_HOPS)
    assert d.reason == "redirect_limit"
    # 307 keeps the method: a blocked mutation stays blocked after the hop
    assert not decide_redirect(rules(allow_graphql_reads=True), E, 307, "PUT", ORIGIN + "/x", "fetch", False, 0).allowed


def test_redirect_method_rules():
    assert redirect_method(303, "POST") == "GET"
    assert redirect_method(302, "POST") == "GET"
    assert redirect_method(307, "POST") == "POST"
    assert redirect_method(308, "DELETE") == "DELETE"
    assert redirect_method(301, "GET") == "GET"


def test_non_http_schemes_blocked():
    assert decide(rules(), E, "GET", "file:///etc/passwd", "document", True).reason == "scheme"
