"""Offline fakes for browser-capture tests: a fake Playwright route / request /
response and a fake browser that drives every request through the real guard.
No sockets, no DNS, no Playwright."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from trafficdiff.capture.denylist import Denylist
from trafficdiff.capture.explorer import Button, Clickable, ClickResult, Form, Link, PageSnapshot
from trafficdiff.capture.guard import NetworkGuard
from trafficdiff.capture.policy import ScopeRules
from trafficdiff.capture.routes import origin_of
from trafficdiff.config import HostMatcher, ScopeConfig

ORIGIN = "https://app.target.com"


def rules(**kw) -> ScopeRules:
    hosts = kw.pop("hosts", ["target.com", "*.target.com"])
    start = kw.pop("start", ORIGIN + "/")
    login_hosts = kw.pop("login_hosts", None)
    return ScopeRules(
        origin=origin_of(start), hosts=HostMatcher(ScopeConfig(allowed_hosts=hosts)),
        denylist=kw.pop("denylist", Denylist()),
        login_hosts=HostMatcher(ScopeConfig(allowed_hosts=login_hosts)) if login_hosts else None, **kw)


class FakeRequest:
    def __init__(self, method: str, url: str, resource_type: str = "document", nav: bool = False,
                 post_data: str | None = None, headers: list[tuple[str, str]] | None = None) -> None:
        self.method = method
        self.url = url
        self.resource_type = resource_type
        self._nav = nav
        self.post_data = post_data
        self._headers = headers or [("accept", "*/*"), ("cookie", "sid=s3cr3t-session")]

    def is_navigation_request(self) -> bool:
        return self._nav

    def headers_array(self) -> list[dict[str, str]]:
        return [{"name": n, "value": v} for n, v in self._headers]


@dataclass
class FakeResponse:
    status: int
    headers: list[tuple[str, str]] = field(default_factory=list)
    payload: bytes = b""
    status_text: str = ""

    @property
    def headers_array(self) -> list[dict[str, str]]:
        return [{"name": n, "value": v} for n, v in self.headers]

    def body(self) -> bytes:
        return self.payload


class FakeRoute:
    def __init__(self, request: FakeRequest, server=None) -> None:
        self.request = request
        self.server = server
        self.result: tuple | None = None
        self.fetches = 0
        self.fetched: list[str] = []

    def fetch(self, max_redirects: int | None = None, timeout: int | None = None, url: str | None = None,
              method: str | None = None, post_data: str | None = None) -> FakeResponse:
        assert max_redirects == 0, "guard must fetch without following redirects"
        self.fetches += 1
        self.fetched.append(url or self.request.url)
        if self.server is None:
            raise AssertionError("unexpected fetch")
        if url is None:
            return self.server(self.request)
        return self.server(FakeRequest(method or "GET", url, self.request.resource_type, post_data=post_data))

    def fulfill(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.result = ("fulfill", status, headers, body)

    def abort(self, code: str = "failed") -> None:
        self.result = ("abort", code)

    def continue_(self) -> None:
        self.result = ("continue",)


class FakeWebSocket:
    def __init__(self, url: str) -> None:
        self.url = url
        self.result: str | None = None

    def close(self, code: int = 1000, reason: str = "") -> None:
        self.result = f"close:{code}"

    def connect_to_server(self) -> None:
        self.result = "connected"


@dataclass
class Page:
    links: list = field(default_factory=list)   # str hrefs (relative ok) or Link objects
    status: int = 200
    redirect: str | None = None
    subrequests: list = field(default_factory=list)  # (method, url, resource_type, body)
    forms: list = field(default_factory=list)
    buttons: list = field(default_factory=list)
    body: dict | None = None
    clickables: list = field(default_factory=list)       # Clickable objects (v1.2)
    click_effects: dict = field(default_factory=dict)    # selector -> ClickEffect


@dataclass
class ClickEffect:
    subrequests: list = field(default_factory=list)  # (method, url, resource_type, body)
    links: list = field(default_factory=list)        # hrefs revealed by the click
    navigate: str | None = None                      # the click moves the page here
    unsafe_now: bool = False                         # the DOM changed: the page-side re-check refuses


class FakeSite:
    """URL path (+query) -> Page. Serves documents, JSON API calls and redirects."""

    def __init__(self, pages: dict[str, Page], api: dict[str, dict] | None = None, origin: str = ORIGIN,
                 scripts: dict[str, str] | None = None) -> None:
        self.pages = pages
        self.api = api or {}
        self.scripts = scripts or {}  # v1.3: path -> JavaScript source
        self.origin = origin
        self.served: list[str] = []

    def key(self, url: str) -> str:
        p = urlsplit(url)
        return p.path + (f"?{p.query}" if p.query else "")

    def server(self, request: FakeRequest) -> FakeResponse:
        self.served.append(f"{request.method} {request.url}")
        k = self.key(request.url)
        if k in self.scripts:
            return FakeResponse(200, [("content-type", "application/javascript; charset=utf-8")],
                                self.scripts[k].encode())
        if k in self.api:
            return FakeResponse(200, [("content-type", "application/json"),
                                      ("set-cookie", "a=1"), ("set-cookie", "b=2"),
                                      ("content-encoding", "gzip")],
                                json.dumps(self.api[k]).encode())
        page = self.pages.get(k)
        if page is None:
            return FakeResponse(404, [("content-type", "text/html")], b"<h1>nope</h1>")
        if page.redirect:
            return FakeResponse(302, [("location", page.redirect)], b"")
        body = json.dumps(page.body or {"page": urlsplit(request.url).path}).encode()
        return FakeResponse(page.status, [("content-type", "application/json")], body)


class FakeBrowser:
    """Navigates by sending every hop and subrequest through the real guard."""

    def __init__(self, site: FakeSite, guard: NetworkGuard) -> None:
        self.site = site
        self.guard = guard
        self.gotos: list[str] = []
        self.logins: list[str] = []

    def __enter__(self) -> FakeBrowser:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def login(self, url: str, wait) -> None:
        self.logins.append(url)
        # login traffic (a POST) goes through the guard in LOGIN phase and is never recorded
        route = FakeRoute(FakeRequest("POST", url, "document", nav=True, post_data="user=a&pass=b"),
                          lambda r: FakeResponse(200, [("content-type", "text/html")], b"ok"))
        self.guard.handle_route(route)
        wait()

    def goto(self, url: str) -> PageSnapshot:
        self.gotos.append(url)
        current = url
        for _ in range(10):  # same protocol as the real driver: guard-checked hops via goto
            route = FakeRoute(FakeRequest("GET", current, "document", nav=True), self.site.server)
            self.guard.handle_route(route)
            if route.result is None or route.result[0] == "abort":
                return PageSnapshot(final_url="", error="blocked")
            assert route.result[0] == "fulfill" and not 300 <= route.result[1] < 400, "3xx reached the browser"
            target = self.guard.take_redirect(current)
            if target is None:
                break
            current = target
        page = self.site.pages.get(self.site.key(current))
        status = route.result[1] if route.result and route.result[0] == "fulfill" else 200
        if page is None:
            return PageSnapshot(final_url=current, status=status)
        for method, sub, rtype, body in page.subrequests:
            self.guard.handle_route(FakeRoute(FakeRequest(method, urljoin(current, sub), rtype, post_data=body),
                                              self.site.server))
        links = tuple(lk if isinstance(lk, Link) else Link(href=urljoin(current, lk)) for lk in page.links)
        links = tuple(Link(urljoin(current, lk.href), lk.text, lk.aria, lk.title, lk.download) for lk in links)
        return PageSnapshot(final_url=current, status=status, links=links,
                            forms=tuple(page.forms), buttons=tuple(page.buttons), clickables=tuple(page.clickables))

    def click(self, page_url: str, target: Clickable) -> ClickResult:
        """Same contract as the real driver: subrequests go through the guard in a click window."""
        self.clicks = getattr(self, "clicks", [])
        self.clicks.append(target.selector)
        page = self.site.pages.get(self.site.key(page_url))
        effect = page.click_effects.get(target.selector) if page else None
        if effect is None:
            return ClickResult("ok")
        if effect.unsafe_now:
            return ClickResult("unsafe")
        rec, blk = len(self.guard.recorded_log), sum(self.guard.blocked.values())
        self.guard.clicking = True
        try:
            for method, sub, rtype, body in effect.subrequests:
                self.guard.handle_route(FakeRoute(FakeRequest(method, urljoin(page_url, sub), rtype, post_data=body),
                                                  self.site.server))
        finally:
            self.guard.clicking = False
        calls = tuple(dict.fromkeys(self.guard.recorded_log[rec:]))
        blocked = sum(self.guard.blocked.values()) - blk
        links = tuple(Link(href=urljoin(page_url, h)) for h in effect.links)
        if effect.navigate:
            return ClickResult("navigated", final_url=urljoin(page_url, effect.navigate), api_calls=calls,
                               blocked_requests=blocked)
        return ClickResult("ok", links=links, api_calls=calls, blocked_requests=blocked)


class Clock:
    def __init__(self, step: float = 0.0) -> None:
        self.t = 0.0
        self.step = step

    def __call__(self) -> float:
        self.t += self.step
        return self.t


__all__ = ["Button", "Clock", "FakeBrowser", "FakeRequest", "FakeResponse", "FakeRoute", "FakeSite",
           "FakeWebSocket", "Form", "Link", "ORIGIN", "Page", "rules"]
