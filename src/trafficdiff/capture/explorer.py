"""Deterministic exploration over a small browser protocol (no Playwright here).

Role A (`discover`): breadth-first from the start URL, links in sorted order, one
concrete page per normalized route by default, hard limits on pages, depth, requests
(the guard's budget) and wall-clock time. Links only: buttons are never clicked and
forms are never submitted in v1.1; both are reported as blocked actions.

Role B (`replay_plan`): the same walk, but only links whose normalized route is in
Role A's plan are followed, and B only ever opens URLs taken from its own pages (plus
its start URL). A's concrete IDs are never used: a plan route that B cannot reach
through its own links is reported as missing, with the reason.
"""

from __future__ import annotations

from collections import Counter, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlsplit, urlunsplit

from trafficdiff.capture.policy import ScopeRules
from trafficdiff.capture.routes import normalize_route

OK = "ok"


@dataclass(frozen=True)
class Link:
    href: str
    text: str = ""
    aria: str = ""
    title: str = ""
    download: bool = False


@dataclass(frozen=True)
class Form:
    action: str
    method: str = "get"
    intent: str = ""   # submit button texts
    aria: str = ""


@dataclass(frozen=True)
class Button:
    text: str = ""
    aria: str = ""


@dataclass(frozen=True)
class PageSnapshot:
    final_url: str
    status: int | None = None
    links: tuple[Link, ...] = ()
    forms: tuple[Form, ...] = ()
    buttons: tuple[Button, ...] = ()
    error: str | None = None   # "blocked", "timeout" or "failed" (never a raw message)


class Browser(Protocol):
    def goto(self, url: str) -> PageSnapshot: ...


class RequestBudget(Protocol):
    exhausted: bool


@dataclass(frozen=True)
class Limits:
    max_pages: int = 50
    max_depth: int = 3
    max_requests: int = 500
    max_duration: float = 600
    samples_per_route: int = 1


@dataclass(frozen=True)
class Visit:
    route: str
    depth: int
    outcome: str
    status: int | None
    final_route: str | None = None   # set when the page ended on another route


@dataclass
class CrawlResult:
    start_route: str
    visits: list[Visit] = field(default_factory=list)
    navigation: set[tuple[str, str]] = field(default_factory=set)
    route_depth: dict[str, int] = field(default_factory=dict)
    blocked_actions: Counter[tuple[str, str, str, str]] = field(default_factory=Counter)  # kind, where, reason, field
    discovered: dict[str, str] = field(default_factory=dict)  # seen, not visited -> why
    stopped_by: str | None = None
    external_links: int = 0
    non_http_links: int = 0
    buttons_not_clicked: int = 0

    @property
    def ok_routes(self) -> list[str]:
        out: set[str] = set()
        for v in self.visits:
            if v.outcome == OK:
                out.add(v.final_route or v.route)
        return sorted(out)

    @property
    def visited_routes(self) -> list[str]:
        return sorted({v.route for v in self.visits})

    def outcome_of(self, route: str) -> str | None:
        """Best outcome seen for a route (ok wins), counting redirect landings."""
        seen = [v.outcome for v in self.visits if v.route == route]
        seen += [OK for v in self.visits if v.final_route == route and v.outcome == OK]
        if not seen:
            return None
        return OK if OK in seen else sorted(seen)[0]


def strip_anchor(url: str) -> str:
    """Drop a plain in-page anchor (`#top`) but keep a hash route (`#/orders/1`)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    frag = parts.fragment
    if frag and (frag.startswith("/") or frag.startswith("!/")):
        return url
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def classify(snap: PageSnapshot, route: str, login_route: str | None, rules: ScopeRules) -> str:
    if snap.error:
        return snap.error
    final = normalize_route(snap.final_url) if snap.final_url else route
    if login_route and final == login_route and route != login_route:
        return "redirected_to_login"
    if snap.final_url and not rules.navigation_allowed(snap.final_url):
        return "left_scope"
    if snap.status is not None and snap.status >= 400:
        return f"http_{snap.status}"
    return OK


class Crawler:
    def __init__(
        self, browser: Browser, rules: ScopeRules, limits: Limits, budget: RequestBudget,
        clock: Callable[[], float], login_route: str | None = None,
        accept: Callable[[str], bool] | None = None,
    ) -> None:
        self.browser = browser
        self.rules = rules
        self.limits = limits
        self.budget = budget
        self.clock = clock
        self.login_route = login_route
        self.accept = accept

    def _stop_reason(self, pages: int, started: float) -> str | None:
        if self.budget.exhausted:
            return "max_requests"
        if pages >= self.limits.max_pages:
            return "max_pages"
        if self.clock() - started >= self.limits.max_duration:
            return "max_duration"
        return None

    def _block(self, res: CrawlResult, kind: str, where: str, reason: str, fld: str = "") -> None:
        res.blocked_actions[(kind, where, reason, fld)] += 1

    def _target_label(self, url: str) -> str:
        if self.rules.navigation_allowed(url):
            return normalize_route(url) or "?"
        try:
            return (urlsplit(url).hostname or "?").lower()
        except ValueError:
            return "?"

    def run(self, start_url: str) -> CrawlResult:
        start_url = strip_anchor(start_url)
        start_route = normalize_route(start_url) or "/"
        res = CrawlResult(start_route=start_route)
        started = self.clock()
        queue: deque[tuple[str, int]] = deque([(start_url, 0)])
        scheduled: Counter[str] = Counter({start_route: 1})
        visited_per_route: Counter[str] = Counter()
        visited_urls: set[str] = set()
        res.route_depth[start_route] = 0
        pages = 0
        while queue:
            stop = self._stop_reason(pages, started)
            if stop:
                res.stopped_by = stop
                for url, _ in queue:
                    r = normalize_route(url) or "?"
                    res.discovered.setdefault(r, f"truncated:{stop}")
                break
            url, depth = queue.popleft()
            route = normalize_route(url) or "?"
            if url in visited_urls or visited_per_route[route] >= self.limits.samples_per_route:
                continue
            visited_urls.add(url)
            visited_per_route[route] += 1
            pages += 1
            snap = self.browser.goto(url)
            outcome = classify(snap, route, self.login_route, self.rules)
            final = normalize_route(snap.final_url) if snap.final_url and not snap.error else None
            landed = final if final and final != route else None
            res.visits.append(Visit(route, depth, outcome, snap.status, landed))
            if outcome != OK:
                continue
            page_route = landed or route
            if landed:
                visited_per_route[landed] += 1
                res.route_depth.setdefault(landed, depth)
            self._actions(res, page_route, snap)
            for link in sorted(snap.links, key=lambda lk: (lk.href, lk.text, lk.aria, lk.title)):
                self._link(res, link, page_route, depth, queue, scheduled, visited_per_route)
        if self.budget.exhausted and res.stopped_by is None:
            res.stopped_by = "max_requests"
        for r in [r for r in res.discovered if visited_per_route[r]]:
            del res.discovered[r]
        return res

    def _actions(self, res: CrawlResult, page_route: str, snap: PageSnapshot) -> None:
        deny = self.rules.denylist
        for b in snap.buttons:
            hit = deny.match_fields({"text": b.text, "aria": b.aria})
            if hit:
                self._block(res, "button", page_route, f"denylist:{hit.word}", hit.field)
            else:
                res.buttons_not_clicked += 1
        for f in snap.forms:
            target = self._target_label(f.action) if f.action else page_route
            hit = deny.match_fields({"url": f.action, "intent": f.intent, "aria": f.aria})
            if hit:
                self._block(res, "form", target, f"denylist:{hit.word}", hit.field)
            else:
                self._block(res, "form", target, "form_submission_disabled", f.method.lower()[:10])

    def _link(
        self, res: CrawlResult, link: Link, page_route: str, depth: int, queue: deque[tuple[str, int]],
        scheduled: Counter[str], visited_per_route: Counter[str],
    ) -> None:
        href = strip_anchor(link.href)
        route = normalize_route(href)
        if route is None:
            res.non_http_links += 1
            return
        if link.download:
            self._block(res, "link", self._target_label(href), "download")
            return
        hit = self.rules.denylist.match_fields(
            {"url": href, "text": link.text, "aria": link.aria, "title": link.title})
        if hit:
            self._block(res, "link", self._target_label(href), f"denylist:{hit.word}", hit.field)
            return
        if not self.rules.navigation_allowed(href):
            res.external_links += 1
            return
        if route != page_route:
            res.navigation.add((page_route, route))
        if self.accept is not None and not self.accept(route):
            res.discovered.setdefault(route, "not_in_plan")
            return
        if max(scheduled[route], visited_per_route[route]) >= self.limits.samples_per_route:
            return
        if depth + 1 > self.limits.max_depth:
            res.discovered.setdefault(route, "truncated:max_depth")
            return
        scheduled[route] += 1
        res.route_depth.setdefault(route, depth + 1)
        queue.append((href, depth + 1))


def discover(
    browser: Browser, start_url: str, rules: ScopeRules, limits: Limits, budget: RequestBudget,
    clock: Callable[[], float], login_route: str | None = None,
) -> CrawlResult:
    return Crawler(browser, rules, limits, budget, clock, login_route).run(start_url)


def replay_plan(
    browser: Browser, start_url: str, plan_routes: Iterable[str], rules: ScopeRules, limits: Limits,
    budget: RequestBudget, clock: Callable[[], float], login_route: str | None = None,
) -> CrawlResult:
    targets = frozenset(plan_routes)
    return Crawler(browser, rules, limits, budget, clock, login_route, accept=targets.__contains__).run(start_url)
