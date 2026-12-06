"""Network-level scope guard: the handler behind `context.route("**/*")` and
`context.route_web_socket("**/*")`.

It only touches the route through a few duck-typed calls (`request`, `fetch`,
`fulfill`, `abort`, `continue_`), so it is tested with plain fakes and never imports
Playwright.

Per-hop redirects: Playwright only routes the first URL of a redirect chain (the
browser follows later hops without calling the handler, also for a fulfilled 3xx).
So the guard never hands a 3xx to the browser:

- It fetches every request itself with `max_redirects=0` (only third-party static
  assets are passed through untouched).
- Subresources (XHR / fetch / assets): each `Location` is checked with the same
  policy, then fetched by the guard, again without following redirects, up to
  `MAX_REDIRECT_HOPS`; the browser gets the final response.
- Navigations: the 3xx is recorded and the browser gets a small inert page instead;
  the driver then opens the checked target with its own `goto()`, which arrives here
  as a new navigation (`take_redirect`). During manual login the stand-in page
  forwards itself, so the analyst's sign-in flow keeps working, still hop by hop.
"""

from __future__ import annotations

import html
import logging
from collections import Counter
from collections.abc import Callable
from dataclasses import replace
from typing import Any
from urllib.parse import urljoin, urlsplit

from trafficdiff.capture.harwriter import HarWriter, build_entry
from trafficdiff.capture.policy import (
    ASSET_TYPES,
    MUTATING_METHODS,
    Decision,
    Phase,
    ScopeRules,
    decide,
    decide_redirect,
    redirect_method,
)
from trafficdiff.capture.routes import normalize_route

log = logging.getLogger(__name__)

# Hop-by-hop / encoding headers that must not be replayed to the browser: the body
# handed back is already decoded.
_DROP_ON_FULFILL = frozenset({"content-encoding", "content-length", "transfer-encoding", "connection"})
MAX_BLOCK_KEYS = 500

# (route, timeout_ms, url, method, post_data) -> response with status / headers_array / body();
# url / method / post_data are None for the browser's own request, set for a redirect hop.
Fetcher = Callable[[Any, int, str | None, str | None, str | None], Any]


def _default_fetch(route: Any, timeout_ms: int, url: str | None, method: str | None,
                   post_data: str | None) -> Any:
    if url is None:
        return route.fetch(max_redirects=0, timeout=timeout_ms)
    return route.fetch(url=url, method=method, post_data=post_data, max_redirects=0, timeout=timeout_ms)


def stand_in_page(target: str, forward: bool) -> bytes:
    """Inert page served in place of a navigation redirect (self-forwarding during login)."""
    meta = f'<meta http-equiv="refresh" content="0;url={html.escape(target, quote=True)}">' if forward else ""
    return f"<!doctype html><html><head>{meta}<title>redirect</title></head><body></body></html>".encode()


def _headers_of(obj: Any) -> list[tuple[str, str]]:
    raw = obj.headers_array
    raw = raw() if callable(raw) else raw
    out: list[tuple[str, str]] = []
    for h in raw or []:
        if isinstance(h, dict):
            out.append((str(h.get("name", "")), str(h.get("value", ""))))
        else:
            out.append((str(h[0]), str(h[1])))
    return out


def _post_data(request: Any) -> str | None:
    try:
        data = request.post_data
    except Exception:  # noqa: BLE001 - binary bodies cannot be decoded: treat as opaque
        return None
    return data if isinstance(data, str) else None


def _is_navigation(request: Any) -> bool:
    try:
        return bool(request.is_navigation_request())
    except Exception:  # noqa: BLE001
        return False


def fulfill_headers(headers: list[tuple[str, str]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, value in headers:
        low = name.lower()
        if low in _DROP_ON_FULFILL:
            continue
        if low in out:
            out[low] = out[low] + ("\n" if low == "set-cookie" else ", ") + value
        else:
            out[low] = value
    return out


def where(url: str, in_scope: bool) -> str:
    """Value-free label for a blocked request: route template in scope, else host only."""
    if in_scope:
        return normalize_route(url) or "?"
    try:
        return (urlsplit(url).hostname or "?").lower()
    except ValueError:
        return "?"


class NetworkGuard:
    def __init__(
        self, rules: ScopeRules, recorder: HarWriter | None = None, max_requests: int = 500,
        fetcher: Fetcher | None = None, fetch_timeout_ms: int = 30_000,
    ) -> None:
        self.rules = rules
        self.recorder = recorder
        self.max_requests = max_requests
        self.fetcher = fetcher or _default_fetch
        self.fetch_timeout_ms = fetch_timeout_ms
        self.phase = Phase.LOGIN
        self.requests_sent = 0      # allowed requests while exploring
        self.exhausted = False      # --max-requests reached: everything else is aborted
        self.recorded = 0
        self.assets_not_recorded = 0
        self.fetch_failures = 0
        self.blocked: Counter[tuple[str, str, str]] = Counter()  # (reason, resource type, where)
        # v1.2: value-free log of recorded requests ("METHOD /normalized/route") so a click can tell
        # which API calls it caused, and a click window in which mutations are always blocked
        self.recorded_log: list[str] = []
        self.clicking = False
        # v1.3: in-memory JS miner hook for in-scope scripts the guard fetched (bytes never kept)
        self.on_script: Callable[[str, int, str, bytes], None] | None = None
        self._hops: dict[str, int] = {}
        self._nav_redirects: dict[str, str] = {}

    # --- bookkeeping ----------------------------------------------------------------------

    def start_exploring(self) -> None:
        self.phase = Phase.EXPLORE
        self._hops.clear()
        self._nav_redirects.clear()

    def take_redirect(self, url: str) -> str | None:
        """The checked redirect target of the navigation to `url`, if it redirected."""
        return self._nav_redirects.pop(url, None)

    def _block(self, reason: str, rtype: str, url: str) -> None:
        if self.phase is not Phase.EXPLORE:
            return
        key = (reason, rtype, where(url, self.rules.in_scope_host(url)))
        if key in self.blocked or len(self.blocked) < MAX_BLOCK_KEYS:
            self.blocked[key] += 1
        else:
            self.blocked[(reason, rtype, "(more)")] += 1

    def _count(self) -> bool:
        """Count one outgoing request; False once the request budget is spent."""
        if self.phase is not Phase.EXPLORE:
            return True
        if self.requests_sent >= self.max_requests:
            self.exhausted = True
            return False
        self.requests_sent += 1
        return True

    def blocked_summary(self) -> list[dict[str, object]]:
        return [
            {"reason": r, "resource_type": t, "where": w, "count": n}
            for (r, t, w), n in sorted(self.blocked.items())
        ]

    # --- handlers -------------------------------------------------------------------------

    def handle_route(self, route: Any) -> None:
        try:
            self._handle(route)
        except Exception:  # noqa: BLE001 - never let a handler error leak a request through
            log.warning("capture guard error; request aborted")
            try:
                route.abort("blockedbyclient")
            except Exception:  # noqa: BLE001
                pass

    def _handle(self, route: Any) -> None:
        req = route.request
        method, url, rtype = req.method.upper(), req.url, (req.resource_type or "other").lower()
        nav = _is_navigation(req)
        body = _post_data(req)
        hops = self._hops.pop(url, 0)
        d = decide(self.rules, self.phase, method, url, rtype, nav, body)
        if d.allowed and self.clicking and method in MUTATING_METHODS and self.rules.allow_mutations:
            # --allow-mutations never extends to clicks: only GraphQL queries (when opted in) pass
            g = decide(replace(self.rules, allow_mutations=False), self.phase, method, url, rtype, nav, body)
            if not g.allowed:
                d = Decision(False, "mutation_during_click")
        if not d.allowed:
            self._block(d.reason, rtype, url)
            route.abort("blockedbyclient")
            return
        if not self._count():
            self._block("max_requests", rtype, url)
            route.abort("blockedbyclient")
            return
        if not d.fetch:
            if self.phase is Phase.EXPLORE and rtype in ASSET_TYPES:
                self.assets_not_recorded += 1
            route.continue_()
            return
        if self.phase is Phase.EXPLORE and rtype in ASSET_TYPES and not d.record:
            self.assets_not_recorded += 1
        self._fetch_and_fulfill(route, req, d, method, url, rtype, nav, body, hops)

    def _fetch(self, route: Any, url: str | None, method: str | None, body: str | None
               ) -> tuple[int, list[tuple[str, str]], bytes, Any] | None:
        try:
            resp = self.fetcher(route, self.fetch_timeout_ms, url, method, body)
            status = int(resp.status)
            headers = _headers_of(resp)
            payload = resp.body() if (method or route.request.method).upper() != "HEAD" else b""
        except Exception:  # noqa: BLE001 - message may echo URLs: never shown
            self.fetch_failures += 1
            return None
        return status, headers, payload, resp

    def _fetch_and_fulfill(
        self, route: Any, req: Any, d: Decision, method: str, url: str, rtype: str,
        nav: bool, body: str | None, hops: int,
    ) -> None:
        got = self._fetch(route, None, None, None)
        cur_url, cur_method, cur_body, record = url, method, body, d.record
        while True:
            if got is None:
                route.abort("failed")
                return
            status, headers, payload, resp = got
            if record and self.recorder is not None:
                self._record(req, cur_method, cur_url, cur_body, status, resp, headers, payload)
            location = next((v for n, v in headers if n.lower() == "location"), "")
            if not (300 <= status < 400 and location):
                break
            target = urljoin(cur_url, location)
            r = decide_redirect(self.rules, self.phase, status, cur_method, target, rtype, nav, hops, cur_body)
            if not r.allowed:
                self._block(r.reason, rtype, target)
                route.abort("blockedbyclient")
                return
            hops += 1
            if nav:  # the driver (or, during login, the page itself) opens the checked target
                self._nav_redirects[url] = target
                self._hops[target] = hops
                cookies = {k: v for k, v in fulfill_headers(headers).items() if k == "set-cookie"}
                route.fulfill(status=200, headers={"content-type": "text/html; charset=utf-8", **cookies},
                              body=stand_in_page(target, forward=self.phase is Phase.LOGIN))
                return
            if not self._count():
                self._block("max_requests", rtype, target)
                route.abort("blockedbyclient")
                return
            next_method = redirect_method(status, cur_method)
            next_body = cur_body if next_method == cur_method else None
            got = self._fetch(route, target, next_method, next_body)
            cur_url, cur_method, cur_body, record = target, next_method, next_body, r.record
        if self.on_script is not None and rtype == "script" and self.phase is Phase.EXPLORE:
            try:
                ctype = next((v for n, v in headers if n.lower() == "content-type"), "")
                self.on_script(cur_url, status, ctype, payload)
            except Exception:  # noqa: BLE001 - mining never affects the page or leaks a value
                pass
        route.fulfill(status=status, headers=fulfill_headers(headers), body=payload)

    def _record(self, req: Any, method: str, url: str, body: str | None, status: int, resp: Any,
                headers: list[tuple[str, str]], payload: bytes) -> None:
        assert self.recorder is not None
        try:
            req_headers = _headers_of(req)
        except Exception:  # noqa: BLE001
            req_headers = []
        status_text = getattr(resp, "status_text", "") or ""
        self.recorder.add(build_entry(method, url, req_headers, body, status, str(status_text), headers, payload))
        self.recorded += 1
        if len(self.recorded_log) < 100_000:
            self.recorded_log.append(f"{method} {normalize_route(url) or '?'}")

    def handle_websocket(self, ws: Any) -> None:
        raw = str(ws.url)
        # ws:// and wss:// are judged as their http(s) equivalents (same host rules)
        url = ("https://" + raw[6:]) if raw.lower().startswith("wss://") else (
            ("http://" + raw[5:]) if raw.lower().startswith("ws://") else raw)
        d = decide(self.rules, self.phase, "GET", url, "websocket", False)
        if not d.allowed or not self._count():
            self._block(d.reason or "max_requests", "websocket", url)
            try:
                ws.close(code=1008, reason="blocked by trafficdiff capture")
            except Exception:  # noqa: BLE001
                pass
            return
        ws.connect_to_server()
