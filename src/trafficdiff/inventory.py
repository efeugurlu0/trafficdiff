"""Module 4 — inventory: path parameterization and endpoint grouping.

GraphQL: a POST whose path contains `/graphql`, or whose JSON body carries a
GraphQL `query`, is keyed per operation: `POST /graphql::GetBilling`. The name
comes from `operationName`, else the first named operation in `query`, else
`<anonymous>`. The operation is appended to the path template, so inventory,
diff, matrix, export and dedup signatures all treat operations separately.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Protocol

from trafficdiff.storage import CaptureRow, Repository

ID_PLACEHOLDER = "{id}"
GRAPHQL_ANONYMOUS = "<anonymous>"
GRAPHQL_SEPARATOR = "::"

_NUMERIC = re.compile(r"^\d+$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
_HEX = re.compile(r"^[0-9a-f]{16,}$", re.I)


class ExchangeLike(Protocol):
    """Anything with these fields (importer.CapturedExchange, storage.CaptureRow)."""

    @property
    def method(self) -> str: ...
    @property
    def host(self) -> str: ...
    @property
    def path(self) -> str: ...
    @property
    def query_keys(self) -> tuple[str, ...]: ...
    @property
    def response_mime(self) -> str: ...


@dataclass(frozen=True, slots=True, order=True)
class EndpointKey:
    host: str
    path_template: str
    method: str
    query_keys: tuple[str, ...]
    content_type: str


@dataclass(frozen=True, slots=True)
class EndpointSummary:
    key: EndpointKey
    hit_count: int


def _is_id(segment: str) -> bool:
    return bool(_NUMERIC.match(segment) or _UUID.match(segment) or _HEX.match(segment))


def template_path(path: str) -> str:
    """Collapse numeric, UUID and hex (16+) ID segments into `{id}`."""
    segments = [s for s in path.split("/") if s]
    if not segments:
        return "/"
    return "/" + "/".join(ID_PLACEHOLDER if _is_id(s) else s for s in segments)


def normalize_content_type(mime: str) -> str:
    """`Application/JSON; charset=utf-8` -> `application/json`."""
    return mime.split(";", 1)[0].strip().lower()


_GQL_NAME = re.compile(r"^[_A-Za-z][_0-9A-Za-z]{0,99}$")
_GQL_STRIP = re.compile(r'"""(?:[^"\\]|\\.|"(?!""))*"""|"(?:[^"\\\n]|\\.)*"|#[^\n]*')
_GQL_TOKEN = re.compile(r"[{}()]|[_A-Za-z][_0-9A-Za-z]*")
_GQL_OPERATIONS = frozenset({"query", "mutation", "subscription"})
_GQL_START = re.compile(r"^\s*(?:\{|(?:query|mutation|subscription|fragment)\b)")


def _gql_clean(query: str) -> str:
    """Drop strings and comments so names inside them are never picked up."""
    return _GQL_STRIP.sub(" ", query)


def first_operation_name(query: str) -> str | None:
    """Name of the first named top-level operation in a GraphQL document."""
    tokens = _GQL_TOKEN.findall(_gql_clean(query))
    depth = 0
    for i, tok in enumerate(tokens):
        if tok in "{(":
            depth += 1
        elif tok in "})":
            depth = max(0, depth - 1)
        elif depth == 0 and tok in _GQL_OPERATIONS and i + 1 < len(tokens):
            nxt = tokens[i + 1]
            if nxt not in "{}()" and _GQL_NAME.match(nxt):
                return nxt
    return None


def graphql_operation(method: str, path: str, body: str | None) -> str | None:
    """Operation name for a GraphQL POST, `<anonymous>` if unnamed, None if not GraphQL."""
    if method.upper() != "POST":
        return None
    data: object = None
    if body:
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            data = None
    query = data.get("query") if isinstance(data, dict) else None
    on_path = "/graphql" in path.lower()
    # Outside a /graphql path, require a GraphQL-shaped query ({..}, query/mutation/...)
    # so REST search bodies like {"query": "shoes"} are not mistaken for GraphQL.
    if not on_path and not (isinstance(query, str) and _GQL_START.match(_gql_clean(query))):
        return None
    if isinstance(data, dict):
        op = data.get("operationName")
        if isinstance(op, str) and _GQL_NAME.match(op):
            return op
        if isinstance(query, str):
            name = first_operation_name(query)
            if name:
                return name
    return GRAPHQL_ANONYMOUS


def _operation_of(ex: ExchangeLike) -> str | None:
    op = getattr(ex, "graphql_operation", None)
    if op is None:
        body = getattr(ex, "request_body", None)
        if body:
            op = graphql_operation(ex.method, ex.path, body)
    return op if isinstance(op, str) and op else None


def endpoint_key(ex: ExchangeLike) -> EndpointKey:
    op = _operation_of(ex)
    suffix = f"{GRAPHQL_SEPARATOR}{op}" if op else ""
    return EndpointKey(
        host=ex.host.lower(),
        path_template=template_path(ex.path) + suffix,
        method=ex.method.upper(),
        query_keys=tuple(sorted(set(ex.query_keys))),
        content_type=normalize_content_type(ex.response_mime),
    )


def build_inventory(items: Iterable[ExchangeLike]) -> list[EndpointSummary]:
    """Pure, in-memory grouping with hit counts, sorted by host/path/method."""
    counts = Counter(endpoint_key(ex) for ex in items)
    return [EndpointSummary(key=k, hit_count=n) for k, n in sorted(counts.items())]


def index_captures(repo: Repository, project_id: int, captures: Sequence[CaptureRow]) -> int:
    """Upsert an endpoint per newly stored capture and link it. Call once per capture.

    Returns the number of distinct endpoints touched.
    """
    touched: set[int] = set()
    for cap in captures:
        k = endpoint_key(cap)
        eid = repo.upsert_endpoint(
            project_id, k.method, k.host, k.path_template, k.query_keys, k.content_type
        )
        repo.assign_endpoint(cap.id, eid)
        touched.add(eid)
    return len(touched)
