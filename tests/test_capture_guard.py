"""v1.1 capture: network guard (fake routes, real policy, real HAR writer, offline)."""

from __future__ import annotations

import json

from capture_fakes import ORIGIN, FakeRequest, FakeResponse, FakeRoute, FakeWebSocket, rules

from trafficdiff.capture.guard import NetworkGuard, fulfill_headers
from trafficdiff.capture.harwriter import HarWriter
from trafficdiff.capture.policy import MAX_REDIRECT_HOPS
from trafficdiff.config import HostMatcher, ScopeConfig
from trafficdiff.importer import import_har


def ok_json(_req):
    return FakeResponse(200, [("content-type", "application/json"), ("content-encoding", "br"),
                              ("content-length", "12")], b'{"id": 7}')


def guard(tmp_path, **kw) -> tuple[NetworkGuard, HarWriter]:
    w = HarWriter(tmp_path / "c.har")
    g = NetworkGuard(rules(**kw.pop("rules", {})), w, **kw)
    g.start_exploring()
    return g, w


def har_entries(w: HarWriter):
    w.close()
    return json.loads(w.path.read_text(encoding="utf-8"))["log"]["entries"]


def test_in_scope_api_call_fetched_without_redirects_fulfilled_and_recorded(tmp_path):
    g, w = guard(tmp_path)
    route = FakeRoute(FakeRequest("GET", "https://api.target.com/v1/me", "fetch"), ok_json)
    g.handle_route(route)
    assert route.fetches == 1
    kind, status, headers, body = route.result
    assert (kind, status, body) == ("fulfill", 200, b'{"id": 7}')
    assert "content-encoding" not in headers and "content-length" not in headers  # body is decoded
    entries = har_entries(w)
    assert [e["request"]["url"] for e in entries] == ["https://api.target.com/v1/me"]
    assert entries[0]["response"]["content"]["text"] == '{"id": 7}'


def test_out_of_scope_xhr_aborted_and_never_fetched(tmp_path):
    g, w = guard(tmp_path)
    route = FakeRoute(FakeRequest("GET", "https://evil.example/steal", "xhr"))
    g.handle_route(route)
    assert route.result == ("abort", "blockedbyclient") and route.fetches == 0
    assert g.blocked_summary() == [{"reason": "out_of_scope_request", "resource_type": "xhr",
                                    "where": "evil.example", "count": 1}]
    assert har_entries(w) == []


def test_out_of_scope_navigation_blocked(tmp_path):
    g, _ = guard(tmp_path)
    route = FakeRoute(FakeRequest("GET", "https://evil.example/", "document", nav=True))
    g.handle_route(route)
    assert route.result[0] == "abort"


def test_redirect_to_out_of_scope_blocked_at_the_hop(tmp_path):
    g, w = guard(tmp_path)
    route = FakeRoute(FakeRequest("GET", ORIGIN + "/go", "document", nav=True),
                      lambda r: FakeResponse(302, [("location", "https://evil.example/landing")]))
    g.handle_route(route)
    assert route.result == ("abort", "blockedbyclient")
    assert g.blocked_summary()[0]["reason"] == "redirect:out_of_scope_navigation"
    assert g.blocked_summary()[0]["where"] == "evil.example"
    # the in-scope 3xx itself is recorded; the target never is
    assert [e["response"]["status"] for e in har_entries(w)] == [302]


def test_redirect_to_denylisted_in_scope_path_blocked(tmp_path):
    g, _ = guard(tmp_path)
    route = FakeRoute(FakeRequest("GET", ORIGIN + "/account", "document", nav=True),
                      lambda r: FakeResponse(302, [("location", "/session/sign-out")]))
    g.handle_route(route)
    assert route.result[0] == "abort"
    assert g.blocked_summary()[0]["reason"] == "redirect:denylist:signout"


def test_xhr_redirect_out_of_scope_blocked(tmp_path):
    g, _ = guard(tmp_path)
    route = FakeRoute(FakeRequest("GET", "https://api.target.com/v1/x", "fetch"),
                      lambda r: FakeResponse(307, [("location", "https://collector.evil/x")]))
    g.handle_route(route)
    assert route.result[0] == "abort"
    assert g.blocked_summary()[0]["reason"] == "redirect:out_of_scope_request"


def test_navigation_redirect_never_reaches_the_browser_as_3xx(tmp_path):
    """Playwright does not route later hops of a redirect the browser follows itself, so
    the browser gets an inert stand-in page and the driver opens the checked target."""
    g, w = guard(tmp_path)
    first = FakeRoute(FakeRequest("GET", ORIGIN + "/a", "document", nav=True),
                      lambda r: FakeResponse(302, [("location", "/b"), ("set-cookie", "k=v")]))
    g.handle_route(first)
    kind, status, headers, body = first.result
    assert (kind, status) == ("fulfill", 200) and "location" not in headers
    assert headers["set-cookie"] == "k=v" and b"refresh" not in body
    assert g.take_redirect(ORIGIN + "/a") == ORIGIN + "/b"
    assert g.take_redirect(ORIGIN + "/a") is None
    second = FakeRoute(FakeRequest("GET", ORIGIN + "/b", "document", nav=True),
                       lambda r: FakeResponse(302, [("location", "https://evil.example/")]))
    g.handle_route(second)
    assert second.result[0] == "abort"
    assert [e["response"]["status"] for e in har_entries(w)] == [302, 302]


def test_login_redirect_stand_in_forwards_itself(tmp_path):
    g = NetworkGuard(rules(), None)
    r = FakeRoute(FakeRequest("POST", ORIGIN + "/login", "document", nav=True, post_data="u=a"),
                  lambda req: FakeResponse(302, [("location", "/home?x=<a>")]))
    g.handle_route(r)
    body = r.result[3]
    assert b'http-equiv="refresh"' in body and b"<a>" not in body
    assert g.take_redirect(ORIGIN + "/login") == ORIGIN + "/home?x=<a>"


def test_subresource_redirect_chain_followed_by_guard_hop_by_hop(tmp_path):
    g, w = guard(tmp_path)

    def server(req):
        if req.url.endswith("/v1/old"):
            return FakeResponse(301, [("location", "/v1/new")])
        return FakeResponse(200, [("content-type", "application/json")], b'{"ok": true}')
    r = FakeRoute(FakeRequest("GET", "https://api.target.com/v1/old", "fetch"), server)
    g.handle_route(r)
    assert r.fetched == ["https://api.target.com/v1/old", "https://api.target.com/v1/new"]
    assert r.result[:2] == ("fulfill", 200) and r.result[3] == b'{"ok": true}'
    assert [e["request"]["url"] for e in har_entries(w)] == ["https://api.target.com/v1/old",
                                                            "https://api.target.com/v1/new"]
    assert g.requests_sent == 2


def test_subresource_second_hop_out_of_scope_blocked(tmp_path):
    g, _ = guard(tmp_path)

    def server(req):
        if req.url.endswith("/one"):
            return FakeResponse(302, [("location", "/two")])
        return FakeResponse(302, [("location", "https://collector.evil/x")])
    r = FakeRoute(FakeRequest("GET", "https://api.target.com/one", "fetch"), server)
    g.handle_route(r)
    assert r.result == ("abort", "blockedbyclient")
    assert r.fetched == ["https://api.target.com/one", "https://api.target.com/two"]


def test_redirect_loop_stops_at_hop_limit(tmp_path):
    g, _ = guard(tmp_path)
    url = ORIGIN + "/loop"
    results = []
    for _ in range(MAX_REDIRECT_HOPS + 3):  # behave like the driver: follow take_redirect
        r = FakeRoute(FakeRequest("GET", url, "document", nav=True),
                      lambda req: FakeResponse(302, [("location", "/loop")]))
        g.handle_route(r)
        results.append(r.result[0])
        if r.result[0] == "abort" or g.take_redirect(url) is None:
            break
    assert results[-1] == "abort" and len(results) == MAX_REDIRECT_HOPS + 1
    assert any(b["reason"] == "redirect_limit" for b in g.blocked_summary())

    api = FakeRoute(FakeRequest("GET", "https://api.target.com/loop", "fetch"),
                    lambda req: FakeResponse(302, [("location", "/loop")]))
    g.handle_route(api)
    assert api.result[0] == "abort" and api.fetches == MAX_REDIRECT_HOPS + 1


def test_mutation_blocked_and_never_fetched(tmp_path):
    g, w = guard(tmp_path)
    route = FakeRoute(FakeRequest("POST", "https://api.target.com/v1/items", "fetch", post_data='{"a":1}'), ok_json)
    g.handle_route(route)
    assert route.result[0] == "abort" and route.fetches == 0
    assert har_entries(w) == []


def test_graphql_read_allowed_when_opted_in(tmp_path):
    g, w = guard(tmp_path, rules={"allow_graphql_reads": True})
    q = FakeRoute(FakeRequest("POST", "https://api.target.com/graphql", "fetch",
                              post_data='{"query": "query Me { me { id } }"}'), ok_json)
    m = FakeRoute(FakeRequest("POST", "https://api.target.com/graphql", "fetch",
                              post_data='{"query": "mutation D { deleteMe }"}'), ok_json)
    g.handle_route(q)
    g.handle_route(m)
    assert q.result[0] == "fulfill" and m.result[0] == "abort" and m.fetches == 0
    entries = har_entries(w)
    assert len(entries) == 1 and entries[0]["request"]["postData"]["text"].startswith('{"query"')


def test_third_party_assets_continue_untouched_and_are_not_recorded(tmp_path):
    g, w = guard(tmp_path)
    for url, rtype in (("https://cdn.example.net/app.js", "script"), ("https://fonts.example.net/f.woff2", "font"),
                       ("https://img.example.net/x.png", "image"), ("https://cdn.example.net/s.css", "stylesheet")):
        r = FakeRoute(FakeRequest("GET", url, rtype))
        g.handle_route(r)
        assert r.result == ("continue",) and r.fetches == 0
    # same-origin assets are fetched (so their redirects are checked) but not recorded
    png = FakeRoute(FakeRequest("GET", ORIGIN + "/logo.png", "image"),
                    lambda req: FakeResponse(302, [("location", "https://img.example.net/logo.png")])
                    if req.url.startswith(ORIGIN) else FakeResponse(200, [("content-type", "image/png")], b"png"))
    g.handle_route(png)
    # a hop to a third-party asset host is allowed like any third-party asset, and still not recorded
    assert png.fetches == 2 and png.result[:2] == ("fulfill", 200)
    assert g.assets_not_recorded == 5
    assert har_entries(w) == []


def test_in_scope_asset_redirect_to_denylisted_in_scope_path_blocked(tmp_path):
    g, _ = guard(tmp_path)
    r = FakeRoute(FakeRequest("GET", ORIGIN + "/pixel.gif", "image"),
                  lambda req: FakeResponse(302, [("location", "/session/logout.gif")]))
    g.handle_route(r)
    assert r.result[0] == "abort"
    assert g.blocked_summary()[0]["reason"] == "redirect:denylist:logout"


def test_strict_assets_blocks_third_party(tmp_path):
    g, _ = guard(tmp_path, rules={"strict_assets": True})
    r = FakeRoute(FakeRequest("GET", "https://cdn.example.net/app.js", "script"))
    g.handle_route(r)
    assert r.result[0] == "abort"


def test_record_assets_records_in_scope_only(tmp_path):
    g, w = guard(tmp_path, rules={"record_assets": True})
    png = lambda r: FakeResponse(200, [("content-type", "image/png")], b"\x89PNG\r\n\x1a\n\x00\xff")  # noqa: E731
    a = FakeRoute(FakeRequest("GET", ORIGIN + "/logo.png", "image"), png)
    b = FakeRoute(FakeRequest("GET", "https://cdn.example.net/x.png", "image"), png)
    g.handle_route(a)
    g.handle_route(b)
    assert a.result[0] == "fulfill" and b.result == ("continue",)
    entries = har_entries(w)
    assert len(entries) == 1 and entries[0]["response"]["content"]["encoding"] == "base64"


def test_websockets_blocked_by_default_and_scoped_when_allowed(tmp_path):
    g, _ = guard(tmp_path)
    ws = FakeWebSocket("wss://app.target.com/live")
    g.handle_websocket(ws)
    assert ws.result == "close:1008"
    assert g.blocked_summary()[0]["reason"] == "websocket_blocked"
    (tmp_path / "x").mkdir()
    g2, _ = guard(tmp_path / "x", rules={"allow_websockets": True})
    ok, evil = FakeWebSocket("wss://app.target.com/live"), FakeWebSocket("wss://evil.example/live")
    g2.handle_websocket(ok)
    g2.handle_websocket(evil)
    assert ok.result == "connected" and evil.result == "close:1008"


def test_max_requests_exhausts_budget(tmp_path):
    g, _ = guard(tmp_path, max_requests=2)
    results = []
    for i in range(4):
        r = FakeRoute(FakeRequest("GET", f"https://api.target.com/v1/x{i}", "fetch"), ok_json)
        g.handle_route(r)
        results.append(r.result[0])
    assert results == ["fulfill", "fulfill", "abort", "abort"]
    assert g.exhausted and g.requests_sent == 2


def test_login_phase_not_recorded_not_counted(tmp_path):
    w = HarWriter(tmp_path / "c.har")
    g = NetworkGuard(rules(), w, max_requests=1)
    r = FakeRoute(FakeRequest("POST", ORIGIN + "/login", "document", nav=True, post_data="u=a&p=secret"),
                  lambda req: FakeResponse(302, [("location", "/home"), ("set-cookie", "sid=1")]))
    g.handle_route(r)
    assert r.result[0] == "fulfill" and g.requests_sent == 0
    assert har_entries(w) == []


def test_fetch_failure_aborts(tmp_path):
    g, _ = guard(tmp_path)

    def boom(_req):
        raise RuntimeError("net::ERR_CONNECTION_RESET at https://api.target.com/?token=abc")

    r = FakeRoute(FakeRequest("GET", "https://api.target.com/v1/x", "fetch"), boom)
    g.handle_route(r)
    assert r.result == ("abort", "failed") and g.fetch_failures == 1


def test_handler_errors_fail_closed(tmp_path):
    g, _ = guard(tmp_path)

    class Broken(FakeRoute):
        def fulfill(self, **kw):
            raise RuntimeError("boom")

    r = Broken(FakeRequest("GET", "https://api.target.com/v1/x", "fetch"), ok_json)
    g.handle_route(r)
    assert r.result == ("abort", "blockedbyclient")


def test_fulfill_headers_merge_set_cookie():
    h = fulfill_headers([("Set-Cookie", "a=1"), ("set-cookie", "b=2"), ("Vary", "A"), ("vary", "B"),
                         ("Transfer-Encoding", "chunked")])
    assert h == {"set-cookie": "a=1\nb=2", "vary": "A, B"}


def test_blocked_requests_never_name_in_scope_concrete_values(tmp_path):
    g, _ = guard(tmp_path)
    g.handle_route(FakeRoute(FakeRequest("DELETE", "https://api.target.com/v1/users/98765?token=abc", "fetch")))
    assert g.blocked_summary()[0]["where"] == "/v1/users/{id}?token"


def test_recorded_har_imports_through_existing_importer(tmp_path):
    g, w = guard(tmp_path)
    g.handle_route(FakeRoute(FakeRequest("GET", "https://api.target.com/v1/me", "fetch"), ok_json))
    g.handle_route(FakeRoute(FakeRequest("GET", ORIGIN + "/home", "document", nav=True),
                             lambda r: FakeResponse(200, [("content-type", "text/html")], "héllo".encode())))
    w.close()
    res = import_har(w.path, HostMatcher(ScopeConfig(allowed_hosts=["target.com", "*.target.com"])))
    assert [e.path for e in res.exchanges] == ["/v1/me", "/home"]
    assert res.exchanges[1].response_body == "héllo" and res.skipped_invalid == 0
