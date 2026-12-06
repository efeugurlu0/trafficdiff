"""Optional real-browser smoke test for `trafficdiff capture` (v1.1).

Skipped unless TRAFFICDIFF_BROWSER_TESTS=1 and the `browser` extra is installed. It
drives real Chromium through the real guard, but the "server" is an in-process fake
plugged in as the guard's fetcher, and third-party assets are blocked
(--strict-assets), so no request leaves the machine. Optionally set
TRAFFICDIFF_BROWSER_EXECUTABLE to a Chromium binary.
"""

from __future__ import annotations

import json
import os
from urllib.parse import urlsplit

import pytest
from capture_fakes import ORIGIN, Clock, FakeResponse, rules

pytestmark = pytest.mark.skipif(os.environ.get("TRAFFICDIFF_BROWSER_TESTS") != "1",
                                reason="set TRAFFICDIFF_BROWSER_TESTS=1 to run the real-browser smoke test")

PAGES = {
    "/home": """<html><body>
      <a href="/orders">Orders</a> <a href="/go">Go</a> <a href="/escape">Escape</a>
      <a href="/account/logout">Log out</a> <a href="https://evil.example/">elsewhere</a>
      <button aria-label="Delete account">x</button>
      <img src="https://cdn.example.net/pixel.png">
      <script>
        fetch('https://api.target.com/v1/me');
        fetch('https://api.target.com/v1/items', {method: 'POST', body: '{}'}).catch(() => {});
        fetch('https://collector.evil/x').catch(() => {});
        try { new WebSocket('wss://app.target.com/live'); } catch (e) {}
      </script></body></html>""",
    "/orders": '<html><body><a href="/orders/31337">o</a></body></html>',
    "/orders/31337": "<html><body>order</body></html>",
    "/landing": "<html><body>landed</body></html>",
}


LOGIN_PAGE = b"""<html><body><form id="f" method="post" action="/login">
  <input name="user" value="a"><input name="pass" value="secret-login-pw"></form>
  <script>setTimeout(() => document.getElementById('f').submit(), 100);</script></body></html>"""


def server(req):
    path = urlsplit(req.url).path
    if path == "/login" and getattr(req, "method", "GET") == "POST":
        return FakeResponse(302, [("location", "/home"), ("set-cookie", "sid=smoke; Path=/")])
    if path == "/login":
        return FakeResponse(200, [("content-type", "text/html")], LOGIN_PAGE)
    if path == "/go":
        return FakeResponse(302, [("location", "/landing")])
    if path == "/escape":
        return FakeResponse(302, [("location", "https://evil.example/")])
    if path == "/v1/me":
        return FakeResponse(200, [("content-type", "application/json"), ("access-control-allow-origin", ORIGIN)],
                            b'{"id": 1}')
    if path in PAGES:
        return FakeResponse(200, [("content-type", "text/html")], PAGES[path].encode())
    return FakeResponse(404, [("content-type", "text/html")], b"nope")


def test_real_chromium_walk(tmp_path):
    pytest.importorskip("playwright.sync_api")
    from trafficdiff.capture.explorer import Limits, discover
    from trafficdiff.capture.guard import NetworkGuard
    from trafficdiff.capture.harwriter import HarWriter
    from trafficdiff.capture.pw_driver import PlaywrightBrowser

    served: list[str] = []

    class Req:
        def __init__(self, url, method="GET"):
            self.url = url
            self.method = method

    def fetcher(route, timeout_ms, url=None, method=None, post_data=None):
        served.append(url or route.request.url)
        return server(Req(url, method or "GET") if url else route.request)

    r = rules(strict_assets=True)
    w = HarWriter(tmp_path / "smoke.har")
    g = NetworkGuard(r, w, fetcher=fetcher)
    g.start_exploring()
    with PlaywrightBrowser(g, headless=True, settle_ms=500,
                           executable_path=os.environ.get("TRAFFICDIFF_BROWSER_EXECUTABLE") or None) as b:
        res = discover(b, ORIGIN + "/home", r, Limits(max_pages=10), g, Clock(), None)
    w.close()

    outcomes = {v.route: (v.outcome, v.final_route) for v in res.visits}
    assert outcomes["/home"][0] == "ok"
    assert outcomes["/orders/{id}"][0] == "ok"
    assert outcomes["/go"] == ("ok", "/landing")          # in-scope redirect followed hop by hop
    assert outcomes["/escape"][0] == "blocked"            # out-of-scope hop stopped
    assert not any("evil" in u or "logout" in u for u in served)
    reasons = {b["reason"] for b in g.blocked_summary()}
    assert {"method:POST", "out_of_scope_request", "websocket_blocked", "strict_assets",
            "redirect:out_of_scope_navigation"} <= reasons
    acts = {(k, rsn) for (k, _w, rsn, _f) in res.blocked_actions}
    assert ("link", "denylist:logout") in acts and ("button", "denylist:delete") in acts
    har = json.loads((tmp_path / "smoke.har").read_text(encoding="utf-8"))["log"]["entries"]
    urls = {e["request"]["url"] for e in har}
    assert "https://api.target.com/v1/me" in urls and ORIGIN + "/landing" in urls
    assert not any("cdn.example.net" in u or "evil" in u for u in urls)


def test_real_chromium_manual_login_keeps_guard_running(tmp_path):
    """The login pause pumps Playwright's event loop: the (scripted) sign-in POST and its
    redirect are handled by the guard while the terminal wait is pending, and nothing
    from the login phase is recorded."""
    pytest.importorskip("playwright.sync_api")
    import time

    from trafficdiff.capture.guard import NetworkGuard
    from trafficdiff.capture.harwriter import HarWriter
    from trafficdiff.capture.pw_driver import PlaywrightBrowser

    served: list[str] = []

    class Req:
        def __init__(self, url, method):
            self.url, self.method = url, method

    def fetcher(route, timeout_ms, url=None, method=None, post_data=None):
        served.append(f"{method or route.request.method} {url or route.request.url}")
        return server(Req(url, method or "GET") if url else route.request)

    w = HarWriter(tmp_path / "login.har")
    g = NetworkGuard(rules(), w, fetcher=fetcher)
    with PlaywrightBrowser(g, headless=True,
                           executable_path=os.environ.get("TRAFFICDIFF_BROWSER_EXECUTABLE") or None) as b:
        b.login(ORIGIN + "/login", lambda: time.sleep(2))
        g.start_exploring()
        snap = b.goto(ORIGIN + "/orders")
    w.close()
    assert f"POST {ORIGIN}/login" in served and f"GET {ORIGIN}/home" in served
    assert snap.status == 200 and snap.error is None
    entries = json.loads((tmp_path / "login.har").read_text(encoding="utf-8"))["log"]["entries"]
    assert [e["request"]["url"] for e in entries] == [ORIGIN + "/orders"]
    assert "secret-login-pw" not in (tmp_path / "login.har").read_text(encoding="utf-8")


CLICK_PAGES = {
    "/app": """<html><body>
      <div role="tablist"><button role="tab" onclick="fetch('https://api.target.com/v1/tabs/billing')">Billing
        ZqSmokeButtonPII jane.roe@example.test</button></div>
      <button aria-expanded="false" onclick="document.getElementById('d').innerHTML =
        '<a href=&quot;/hidden&quot;>hidden</a>'; this.setAttribute('aria-expanded','true')">More</button>
      <div id="d"></div>
      <button onclick="fetch('https://api.target.com/v1/items', {method: 'POST', body: '{}'}).catch(() => {})">
        Refresh</button>
      <button onclick="history.pushState({}, '', '/app/panel')">Panel</button>
      <button onclick="fetch('https://api.target.com/v1/danger', {method: 'DELETE'})">Delete everything</button>
      <form action="/app/save" method="post"><button>Go</button><button type="button">Inner</button></form>
      <button type="submit">Send it</button>
    </body></html>""",
    "/hidden": "<html><body>hidden page</body></html>",
    "/app/panel": "<html><body>panel</body></html>",
}


def test_real_chromium_safe_clicks(tmp_path):
    """v1.2 --click-buttons against real Chromium: tabs / toggles / plain buttons are clicked,
    revealed links and API calls are captured, mutations are blocked, forms and denylisted
    or submit controls are never clicked, and no button text reaches the plan."""
    pytest.importorskip("playwright.sync_api")
    from trafficdiff.capture.explorer import ClickSettings, Limits, discover
    from trafficdiff.capture.guard import NetworkGuard
    from trafficdiff.capture.harwriter import HarWriter
    from trafficdiff.capture.plan import build_plan, plan_json
    from trafficdiff.capture.pw_driver import PlaywrightBrowser

    served: list[str] = []

    class Req:
        def __init__(self, url, method="GET"):
            self.url = url
            self.method = method

    def fetcher(route, timeout_ms, url=None, method=None, post_data=None):
        req = Req(url, method or "GET") if url else route.request
        served.append(f"{req.method} {req.url}")
        path = urlsplit(req.url).path
        if path.startswith("/v1/"):
            return FakeResponse(200, [("content-type", "application/json")], b'{"ok": true}')
        if path in CLICK_PAGES:
            return FakeResponse(200, [("content-type", "text/html")], CLICK_PAGES[path].encode())
        return FakeResponse(404, [("content-type", "text/html")], b"nope")

    r = rules(strict_assets=True)
    w = HarWriter(tmp_path / "clicks.har")
    g = NetworkGuard(r, w, fetcher=fetcher)
    g.start_exploring()
    with PlaywrightBrowser(g, headless=True, settle_ms=500,
                           executable_path=os.environ.get("TRAFFICDIFF_BROWSER_EXECUTABLE") or None) as b:
        res = discover(b, ORIGIN + "/app", r, Limits(max_pages=10), g, Clock(), None,
                       clicks=ClickSettings(True, 10))
    w.close()
    assert res.clicks == 4, res.click_actions
    assert "GET /v1/tabs/billing" in res.api_from_clicks
    assert {"/hidden", "/app/panel"} <= res.routes_from_clicks
    assert "/hidden" in res.ok_routes
    assert not any(s.startswith(("POST", "DELETE")) for s in served)
    acts = {rsn for (k, _w, rsn, _f) in res.blocked_actions if k == "click"}
    assert {"inside_form", "type_submit", "denylist:delete", "guard_blocked_request"} <= acts
    plan = plan_json(build_plan(res, project="p", role="A", origin=ORIGIN, login_route=None, limits={}))
    assert "ZqSmokeButtonPII" not in plan and "jane.roe" not in plan and "Billing" not in plan


def test_real_chromium_scripts_are_mined_in_memory_and_never_recorded(tmp_path):
    """v1.3: a same-origin <script src> fetched by the guard reaches the JS miner as bytes in memory;
    the HAR never holds it, and only value-free facts are kept."""
    pytest.importorskip("playwright.sync_api")
    from trafficdiff.capture.explorer import Limits, discover
    from trafficdiff.capture.guard import NetworkGuard
    from trafficdiff.capture.harwriter import HarWriter
    from trafficdiff.capture.pw_driver import PlaywrightBrowser
    from trafficdiff.passive.js_miner import MinerSettings, ScriptCollector

    key = "AKIAQ3V7ZK2M9XL4WPRT"
    js = (f'const k="{key}";fetch("/api/v1/admin/impersonate").catch(()=>{{}});'
          'if (window.isFeatureEnabled && isFeatureEnabled("staff_tools")) {}').encode()
    page = b'<html><body><script src="/static/app.js"></script>hi</body></html>'

    def fetcher(route, timeout_ms, url=None, method=None, post_data=None):
        path = urlsplit(url or route.request.url).path
        if path == "/static/app.js":
            return FakeResponse(200, [("content-type", "application/javascript")], js)
        if path == "/app":
            return FakeResponse(200, [("content-type", "text/html")], page)
        return FakeResponse(404, [("content-type", "text/html")], b"nope")

    r = rules()
    w = HarWriter(tmp_path / "smoke.har")
    g = NetworkGuard(r, w, fetcher=fetcher)
    col = ScriptCollector(MinerSettings(in_scope=lambda n: n.endswith("target.com")))
    g.on_script = col.add
    g.start_exploring()
    with PlaywrightBrowser(g, headless=True, settle_ms=500,
                           executable_path=os.environ.get("TRAFFICDIFF_BROWSER_EXECUTABLE") or None) as b:
        discover(b, ORIGIN + "/app", r, Limits(max_pages=2), g, Clock(), None)
    w.close()
    har = json.loads((tmp_path / "smoke.har").read_text(encoding="utf-8"))["log"]["entries"]
    assert not any(e["request"]["url"].endswith(".js") for e in har)
    (rec,) = col.items()
    assert rec.route == "/static/app.js"
    assert rec.facts["endpoints"] == [{"path": "/api/v1/admin/impersonate"}]
    assert rec.facts["secrets"] == [{"pattern": "aws_access_key_id", "count": 1}]
    assert key not in json.dumps(rec.facts)
