"""URL -> normalized route, the only form in which pages are stored or compared.

A route is the templated path, plus sorted query *key names*, plus a templated
hash-router fragment (`#/orders/{id}`). Query values are never kept. On top of
inventory's `{id}` rule (numeric, UUID, 16+ hex), capture also templates path
segments that could carry a personal or concrete value: anything with `@`, a run of
4+ digits (`order-12345`) or a long opaque token (24+ chars, no separators), so a
discovery plan holds no concrete resource IDs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from trafficdiff.identity import ID_PLACEHOLDER, template_path

_DIGITS = re.compile(r"\d{4,}")
_OPAQUE = re.compile(r"^[A-Za-z0-9_~.=+-]{24,}$")
MAX_ROUTE_LEN = 2048


def _segment(seg: str) -> str:
    if template_path("/" + seg) == "/" + ID_PLACEHOLDER:
        return ID_PLACEHOLDER
    if "@" in seg or _DIGITS.search(seg) or (_OPAQUE.match(seg) and not re.search(r"[-_.]", seg)):
        return ID_PLACEHOLDER
    return seg


def template(path: str) -> str:
    segments = [s for s in path.split("/") if s]
    return "/" + "/".join(_segment(s) for s in segments)


@dataclass(frozen=True)
class Origin:
    scheme: str
    host: str
    port: int

    def __str__(self) -> str:
        default = {"http": 80, "https": 443}.get(self.scheme)
        return f"{self.scheme}://{self.host}" + ("" if self.port == default else f":{self.port}")


def origin_of(url: str) -> Origin | None:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    return Origin(parts.scheme, parts.hostname.lower().rstrip("."), port or (443 if parts.scheme == "https" else 80))


def _fragment_route(fragment: str) -> str:
    frag = fragment[1:] if fragment.startswith("!") else fragment
    if not frag.startswith("/"):
        return ""  # an in-page anchor, not a hash route
    return "#" + template(frag.split("?", 1)[0])


def normalize_route(url: str) -> str | None:
    """`https://h/orders/123?tab=a&x=1#/p/9` -> `/orders/{id}?tab,x#/p/{id}`; None if not http(s)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https"):
        return None
    route = template(parts.path or "/")
    keys = sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
    if keys:
        route += "?" + ",".join(keys)
    route += _fragment_route(parts.fragment)
    return route[:MAX_ROUTE_LEN]


def route_parameters(route: str) -> dict[str, object]:
    """Value-free parameter description of a route."""
    base, _, frag = route.partition("#")
    path, _, query = base.partition("?")
    segs = [s for s in path.split("/") if s]
    out: dict[str, object] = {
        "route": route,
        "path_params": [i for i, s in enumerate(segs) if s == ID_PLACEHOLDER],
        "query_keys": [k for k in query.split(",") if k],
    }
    if frag:
        fsegs = [s for s in frag.split("/") if s]
        out["fragment_params"] = [i for i, s in enumerate(fsegs) if s == ID_PLACEHOLDER]
    return out


def has_parameters(route: str) -> bool:
    return ID_PLACEHOLDER in route


def path_allowed(path: str, allow_paths: list[str], deny_paths: list[str]) -> bool:
    """Segment-boundary prefix match: `/app` covers `/app` and `/app/x`, not `/apple`."""
    def under(prefix: str) -> bool:
        return prefix == "/" or path == prefix or path.startswith(prefix + "/")
    if any(under(p) for p in deny_paths):
        return False
    return not allow_paths or any(under(p) for p in allow_paths)
