"""Explicit identity model (schema v2): what a stored exchange *is*, field by field.

Every capture is described by seven independent identities, so N-role analysis
(and later, concrete-resource replay planning) never has to re-derive them:

- `endpoint_identity`: normalized route, e.g. `/api/invoices/{id}`
- `http_method`: upper-case method
- `operation_identity`: GraphQL operation name (`<anonymous>` if unnamed) or None
- `concrete_resource_hash`: keyed hash of the concrete resource (host, raw path,
  query pairs, GraphQL operation + variables), HMAC-SHA256 with the per-project
  key. `/api/invoices/101` and `/api/invoices/202` get different hashes; reports
  and the boundary matrix only ever show counts or short hash prefixes.
- `auth_context`: arbitrary role label (`admin`, `member`, `guest`, `unauth`, ...)
- `response_structure`: the Phase A-redacted response body (missing / null /
  empty stay distinct; the differ reads it structurally)
- `authorization_outcome`: HTTP status code and status class (`2xx`, `4xx`, ...)

This module only depends on the standard library so storage can use it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlsplit, urlunsplit

ID_PLACEHOLDER = "{id}"
RESOURCE_HASH_LEN = 32      # hex chars stored (128 bits)
RESOURCE_REF_LEN = 12       # hex chars ever shown

_NUMERIC = re.compile(r"^\d+$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
_HEX = re.compile(r"^[0-9a-f]{16,}$", re.I)


def _is_id(segment: str) -> bool:
    return bool(_NUMERIC.match(segment) or _UUID.match(segment) or _HEX.match(segment))


def template_path(path: str) -> str:
    """Collapse numeric, UUID and hex (16+) ID segments into `{id}`."""
    segments = [s for s in path.split("/") if s]
    if not segments:
        return "/"
    return "/" + "/".join(ID_PLACEHOLDER if _is_id(s) else s for s in segments)


def status_class(status: int) -> str:
    """`200` -> `2xx`, `403` -> `4xx`."""
    return f"{status // 100}xx"


def graphql_variables(body: str | None) -> Any:
    """`variables` of a single GraphQL request object (already redacted), else None."""
    if not body:
        return None
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return None
    return data.get("variables") if isinstance(data, dict) else None


def resource_identity(
    host: str, path: str, url: str, operation: str | None = None, variables: Any = None
) -> str:
    """Canonical concrete-resource string (method excluded: GET and DELETE of /x/1 are one resource)."""
    try:
        query = sorted(parse_qsl(urlsplit(url).query, keep_blank_values=True))
    except ValueError:
        query = []
    parts: dict[str, Any] = {"h": host.lower(), "p": path or "/", "q": query}
    if operation:
        parts["op"] = operation
    if variables is not None:
        parts["v"] = variables
    try:
        return json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        parts.pop("v", None)
        return json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def concrete_resource_hash(
    key: bytes, host: str, path: str, url: str, operation: str | None = None, variables: Any = None
) -> str:
    """HMAC-SHA256(per-project key, "resource:" + canonical identity), hex prefix. Never reversible."""
    ident = resource_identity(host, path, url, operation, variables)
    return hmac.new(key, f"resource:{ident}".encode(), hashlib.sha256).hexdigest()[:RESOURCE_HASH_LEN]


@dataclass(frozen=True, slots=True)
class IdentityRecord:
    """The explicit v2 identity view of one stored capture (see module doc)."""

    endpoint_identity: str
    http_method: str
    operation_identity: str | None
    concrete_resource_hash: str | None
    auth_context: str
    response_structure: str | None
    authorization_outcome: int

    @property
    def status_class(self) -> str:
        return status_class(self.authorization_outcome)


# --- zero raw IDs in storage (v0.3.1) -----------------------------------------------------------
#
# Concrete identifiers in URLs (`/api/invoices/987654321`, `?invoice_id=42`) are
# replaced by `{id}` before a capture is written. Concrete resources stay
# distinguishable through `concrete_resource_hash`, which is computed from the
# unscrubbed path first. Headers that carry a URL (Referer, Location,
# Content-Location) get the same treatment.

URL_HEADERS = frozenset({"referer", "location", "content-location"})


def _scrub_query(query: str) -> str:
    if not query:
        return query
    out: list[str] = []
    for piece in query.split("&"):
        key, sep, value = piece.partition("=")
        out.append(f"{key}={ID_PLACEHOLDER}" if sep and _is_id(unquote_plus(value)) else piece)
    return "&".join(out)


def scrub_url(url: str) -> str:
    """URL with ID path segments and ID-valued query parameters replaced by `{id}`; fragment dropped."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return template_path(url) if url.startswith("/") else url
    if not parts.scheme and not parts.netloc and not parts.path.startswith("/"):
        return url  # not a URL or absolute path: leave untouched
    path = template_path(parts.path) if parts.path else parts.path
    return urlunsplit((parts.scheme, parts.netloc, path, _scrub_query(parts.query), ""))


def scrub_headers(headers: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    return tuple((n, scrub_url(v) if n.lower() in URL_HEADERS else v) for n, v in headers)


def has_raw_path_id(path: str) -> bool:
    return any(_is_id(s) for s in path.split("/") if s)
