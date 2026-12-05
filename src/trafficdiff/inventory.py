"""Module 4 — inventory: path parameterization and endpoint grouping."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Protocol

from trafficdiff.storage import CaptureRow, Repository

ID_PLACEHOLDER = "{id}"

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


def endpoint_key(ex: ExchangeLike) -> EndpointKey:
    return EndpointKey(
        host=ex.host.lower(),
        path_template=template_path(ex.path),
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
