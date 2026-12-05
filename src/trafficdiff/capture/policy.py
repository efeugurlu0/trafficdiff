"""Network scope policy for browser capture: pure decisions, no Playwright.

Every request the browser makes is classified here by the guard (`guard.py`):

- Navigations (top level and frames) must stay on the start origin, under the
  allowed path prefixes and outside the denied ones. During manual login only,
  in-scope hosts and `login_hosts` (e.g. an SSO provider) are also allowed.
- XHR / fetch / other subresources must match `scope.allowed_hosts`.
- Static render assets (script, stylesheet, font, image) may come from any host so
  SPAs render; they are never recorded unless `record_assets` (in-scope only), and
  `strict_assets` blocks third-party ones entirely. Third-party assets are the only
  requests passed to the browser untouched; everything else is fetched by the guard
  so each redirect hop is checked.
- WebSockets and EventSource streams are blocked unless `allow_websockets` (then
  in-scope only).
- While exploring: only GET / HEAD pass by default. POST / PUT / PATCH / DELETE need
  `allow_mutations`; `allow_graphql_reads` lets a POST through only when its body is
  GraphQL whose every operation is a `query` (never mutation / subscription;
  persisted queries without a document are blocked because they cannot be checked).
  Request URLs (path, query, fragment) are checked against the denylist.
- Redirect targets get exactly the same check, hop by hop (`decide_redirect`).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import parse_qsl, urlsplit

from trafficdiff.capture.denylist import Denylist
from trafficdiff.capture.routes import Origin, origin_of, path_allowed
from trafficdiff.config import HostMatcher

ASSET_TYPES = frozenset({"script", "stylesheet", "font", "image"})
STREAM_TYPES = frozenset({"websocket", "eventsource"})
UNRECORDED_TYPES = ASSET_TYPES | {"media"}
READ_METHODS = frozenset({"GET", "HEAD"})
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
MAX_REDIRECT_HOPS = 5


class Phase(Enum):
    LOGIN = "login"
    EXPLORE = "explore"


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str = ""       # why it was blocked, e.g. "out_of_scope_request", "denylist:logout"
    record: bool = False   # write it to the HAR
    fetch: bool = False    # fetch it ourselves without following redirects (per-hop check)




@dataclass(frozen=True)
class ScopeRules:
    origin: Origin
    hosts: HostMatcher
    denylist: Denylist = field(default_factory=Denylist)
    allow_paths: tuple[str, ...] = ()
    deny_paths: tuple[str, ...] = ()
    login_hosts: HostMatcher | None = None
    allow_mutations: bool = False
    allow_graphql_reads: bool = False
    allow_websockets: bool = False
    strict_assets: bool = False
    record_assets: bool = False

    def in_scope_host(self, url: str) -> bool:
        return self.hosts.is_url_allowed(url)

    def login_host(self, url: str) -> bool:
        return self.login_hosts is not None and self.login_hosts.is_url_allowed(url)

    def navigation_allowed(self, url: str) -> bool:
        """Same origin as the start URL, in scope, and inside the path rules."""
        o = origin_of(url)
        if o is None or o != self.origin or not self.in_scope_host(url):
            return False
        return path_allowed(urlsplit(url).path or "/", list(self.allow_paths), list(self.deny_paths))


# --- GraphQL read detection ---------------------------------------------------------------

_GQL_STRIP = re.compile(r'"""(?:.|\n)*?"""|"(?:\\.|[^"\\])*"|#[^\n]*')
_GQL_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
MAX_GRAPHQL_BODY = 256 * 1024


def graphql_document_is_read(document: str) -> bool:
    """True only if every top-level definition is a query (or a fragment) and one exists."""
    text = _GQL_STRIP.sub(" ", document)
    depth = 0
    saw_operation = False
    i = 0
    expect_definition = True
    while i < len(text):
        c = text[i]
        if c in "{(":
            if depth == 0 and c == "{" and expect_definition:
                saw_operation = True  # anonymous shorthand `{ ... }` is a query
            depth += 1
            if depth == 1 and c == "{":
                expect_definition = False
        elif c in "})":
            depth -= 1
            if depth < 0:
                return False
            if depth == 0 and c == "}":
                expect_definition = True
        elif depth == 0 and (c.isalpha() or c == "_"):
            m = _GQL_WORD.match(text, i)
            word = m.group(0) if m else ""
            if expect_definition:
                if word == "query":
                    saw_operation = True
                elif word in ("mutation", "subscription"):
                    return False
                elif word != "fragment":
                    return False
                expect_definition = False
            i += len(word)
            continue
        i += 1
    return depth == 0 and saw_operation


def graphql_body_is_read(body: str | None) -> bool:
    if not body or len(body) > MAX_GRAPHQL_BODY:
        return False
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return False
    items = data if isinstance(data, list) else [data]
    if not items or len(items) > 100:
        return False
    for item in items:
        if not isinstance(item, dict):
            return False
        q = item.get("query")
        if not isinstance(q, str) or not graphql_document_is_read(q):
            return False
    return True


def graphql_get_is_mutation(url: str) -> bool:
    """A GET carrying a GraphQL document that is not a pure read (`?query=mutation ...`)."""
    try:
        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    except ValueError:
        return False
    for k, v in pairs:
        if k == "query" and re.search(r"\b(mutation|subscription)\b", _GQL_STRIP.sub(" ", v)):
            return not graphql_document_is_read(v)
    return False


# --- decisions ----------------------------------------------------------------------------

def _scheme_ok(url: str) -> bool:
    try:
        return urlsplit(url).scheme in ("http", "https")
    except ValueError:
        return False


def decide(
    rules: ScopeRules, phase: Phase, method: str, url: str, resource_type: str,
    is_navigation: bool, post_data: str | None = None,
) -> Decision:
    method = method.upper()
    rtype = resource_type.lower()
    if not _scheme_ok(url):
        return Decision(False, "scheme")
    in_scope = rules.in_scope_host(url)
    login = phase is Phase.LOGIN

    if rtype in STREAM_TYPES:
        if not rules.allow_websockets:
            return Decision(False, "websocket_blocked" if rtype == "websocket" else "stream_blocked")
        if not (in_scope or (login and rules.login_host(url))):
            return Decision(False, "out_of_scope_request")
        return Decision(True)  # streams are never fetched or recorded

    if rtype in ASSET_TYPES and not is_navigation:
        if not in_scope and rules.strict_assets and not (login and rules.login_host(url)):
            return Decision(False, "strict_assets")
        if method not in READ_METHODS and not login and not rules.allow_mutations:
            return Decision(False, f"method:{method}")
        if in_scope and not login:
            hit = rules.denylist.match_url(url)
            if hit:
                return Decision(False, f"denylist:{hit.word}")
        record = rules.record_assets and in_scope and not login and method == "GET"
        # In-scope (and login-host) assets are fetched by the guard, so their redirects are
        # checked hop by hop. Third-party assets are passed through untouched: any host is
        # already allowed for them, and --strict-assets blocks them before this point.
        fetch = in_scope or (login and rules.login_host(url))
        return Decision(True, record=record, fetch=fetch)

    if is_navigation:
        ok = rules.navigation_allowed(url) or (login and (in_scope or rules.login_host(url)))
        if not ok:
            return Decision(False, "out_of_scope_navigation")
    elif not (in_scope or (login and rules.login_host(url))):
        return Decision(False, "out_of_scope_request")

    if login:  # the analyst drives the browser; nothing is recorded
        return Decision(True, fetch=True)

    hit = rules.denylist.match_url(url)
    if hit:
        return Decision(False, f"denylist:{hit.word}")
    if method in READ_METHODS:
        if not rules.allow_mutations and graphql_get_is_mutation(url):
            return Decision(False, "graphql_mutation")
    elif method in MUTATING_METHODS:
        if rules.allow_mutations:
            pass
        elif method == "POST" and rules.allow_graphql_reads and graphql_body_is_read(post_data):
            pass
        else:
            return Decision(False, f"method:{method}")
    elif method != "OPTIONS":
        return Decision(False, f"method:{method}")
    return Decision(True, record=in_scope and rtype not in UNRECORDED_TYPES, fetch=True)


def redirect_method(status: int, method: str) -> str:
    """The method a browser uses for the next hop (303 -> GET; 301/302 POST -> GET)."""
    method = method.upper()
    if status == 303 and method != "HEAD":
        return "GET"
    if status in (301, 302) and method == "POST":
        return "GET"
    return method


def decide_redirect(
    rules: ScopeRules, phase: Phase, status: int, method: str, target_url: str,
    resource_type: str, is_navigation: bool, hops: int, post_data: str | None = None,
) -> Decision:
    """Re-validate one redirect hop exactly like a fresh request to `target_url`."""
    if hops >= MAX_REDIRECT_HOPS:
        return Decision(False, "redirect_limit")
    next_method = redirect_method(status, method)
    body = post_data if next_method == method.upper() else None
    d = decide(rules, phase, next_method, target_url, resource_type, is_navigation, body)
    if not d.allowed:
        return Decision(False, f"redirect:{d.reason}")
    return d
