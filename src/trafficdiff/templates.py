"""Sanitized verification templates (v1.0): `curl` and raw HTTP request skeletons.

Templates are DISPLAY-ONLY: TrafficDiff never executes them. They are built from
an allowlist and never copy a stored value:

- URL: scheme + host (+ port) of the stored capture, then the path template with
  every ID segment as `<RESOURCE_ID>` and any other value-like segment as
  `<VALUE>`; every query value is `<VALUE>` (query keys only).
- Headers: credential headers the role actually sent become placeholders
  (`Cookie: <ROLE_B_COOKIE>`, `Authorization: <ROLE_B_AUTH>`,
  `X-API-Key: <ROLE_B_API_KEY>`, ...); only `Content-Type` (bare media type) is
  otherwise kept. Unauthenticated roles get no credential header.
- Body: rebuilt from stored request key paths with `<VALUE>` leaves; ID-like or
  sensitive-looking keys become `<KEY>`. GraphQL keeps only the operation name.

A final fail-closed check (Phase A redactor text pass, JWT / email / UUID /
long-hex / long-digit scans, plus any caller-supplied forbidden strings) replaces
the whole template with `TEMPLATE_UNAVAILABLE` if anything looks like a value.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from trafficdiff.identity import _is_id, template_path
from trafficdiff.redactor import EMAIL_RE, JWT_RE, Redactor
from trafficdiff.signals import is_high_entropy_token

TEMPLATE_UNAVAILABLE = "[template unavailable: failed the secret / concrete-ID safety check]"
TEMPLATE_NOTE = "Display-only verification template: fill placeholders manually; TrafficDiff never executes it."
RESOURCE_ID = "<RESOURCE_ID>"
VALUE = "<VALUE>"
KEY = "<KEY>"
_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9._~-]{1,64}$")
_SAFE_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_SAFE_HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}(:\d{1,5})?$")
_MEDIA_TYPE = re.compile(r"^[a-z]+/[a-z0-9.+-]{1,64}$")
_UUID_ANY = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_LONG_HEX = re.compile(r"(?<![A-Za-z0-9])[0-9a-f]{16,}(?![A-Za-z0-9])", re.I)
_LONG_DIGITS = re.compile(r"(?<![\d:])\d{6,}(?!\d)")
_DIGITS = re.compile(r"\d")
_CREDENTIAL_SUFFIX = {"cookie": "COOKIE", "authorization": "AUTH", "proxy-authorization": "PROXY_AUTH",
                      "x-api-key": "API_KEY", "api-key": "API_KEY", "x-auth-token": "AUTH_TOKEN"}


@dataclass(frozen=True, slots=True)
class TemplateInput:
    """Value-free request shape for one role (from a stored, already redacted capture)."""

    method: str
    url: str                                   # stored (scrubbed) URL; only scheme + host + port are used
    path_template: str
    query_keys: tuple[str, ...] = ()
    request_key_paths: tuple[str, ...] = ()
    content_type: str = ""
    graphql_operation: str | None = None
    credential_headers: tuple[str, ...] = ()   # header NAMES the role sent (values never read)
    role: str = "B"
    unauthenticated: bool = False
    forbidden: tuple[str, ...] = field(default=())  # extra strings that must never appear (tests, canaries)


@dataclass(frozen=True, slots=True)
class Templates:
    curl: str
    http: str

    def to_dict(self) -> dict[str, str]:
        return {"curl": self.curl, "http": self.http, "note": TEMPLATE_NOTE}


def role_placeholder(role: str, suffix: str) -> str:
    """`B`, `COOKIE` -> `<ROLE_B_COOKIE>`; role labels are reduced to [A-Z0-9_]."""
    label = re.sub(r"[^A-Z0-9]+", "_", role.upper()).strip("_")[:24] or "X"
    return f"<ROLE_{label}_{suffix}>"


def _segment(seg: str) -> str:
    if seg in ("{id}",) or _is_id(seg):
        return RESOURCE_ID
    if not _SAFE_SEGMENT.match(seg) or is_high_entropy_token(seg) or len(_DIGITS.findall(seg)) >= 4:
        return VALUE
    return seg


def safe_path(path_template: str) -> str:
    segments = [s for s in template_path(path_template.split("?", 1)[0]).split("/") if s]
    return "/" + "/".join(_segment(s) for s in segments)


def _safe_key(key: str) -> str:
    if not _SAFE_KEY.match(key) or _is_id(key) or is_high_entropy_token(key) or len(_DIGITS.findall(key)) >= 4:
        return KEY
    return key


def _origin(url: str) -> tuple[str, str]:
    try:
        parts = urlsplit(url)
    except ValueError:
        return "https", "<HOST>"
    scheme = parts.scheme.lower() if parts.scheme.lower() in ("http", "https") else "https"
    host = parts.netloc.rsplit("@", 1)[-1]
    return scheme, host if _SAFE_HOST.match(host) else "<HOST>"


def _set_path(tree: dict[str, Any], parts: Sequence[str]) -> None:
    node: Any = tree
    for i, raw in enumerate(parts):
        is_list = raw.endswith("[]")
        key = _safe_key(raw[:-2] if is_list else raw)
        last = i == len(parts) - 1
        if is_list:
            lst = node.setdefault(key, [{}]) if isinstance(node, dict) else None
            if not isinstance(lst, list):
                return
            if last:
                node[key] = [VALUE]
                return
            if not lst or not isinstance(lst[0], dict):
                node[key] = [{}]
            node = node[key][0]
        else:
            if last:
                node.setdefault(key, VALUE)
                return
            child = node.setdefault(key, {})
            if not isinstance(child, dict):
                node[key] = child = {}
            node = child


def body_skeleton(key_paths: Iterable[str], graphql_operation: str | None = None) -> str | None:
    """`$.user.name`, `$.items[].sku` -> {"user": {"name": "<VALUE>"}, "items": [{"sku": "<VALUE>"}]}."""
    tree: dict[str, Any] = {}
    for path in sorted(key_paths)[:200]:
        if not path.startswith("$."):
            continue
        parts = [p for p in re.split(r"\.(?![^\[]*\])", path[2:]) if p]
        if parts:
            _set_path(tree, parts)
    if graphql_operation:
        op = graphql_operation if _SAFE_KEY.match(graphql_operation) else "<OPERATION>"
        variables = tree.get("variables") if isinstance(tree.get("variables"), dict) else {}
        tree = {"operationName": op, "query": "<GRAPHQL_QUERY>", "variables": variables}
    return json.dumps(tree, separators=(",", ":"), sort_keys=True) if tree else None


def _credential_lines(inp: TemplateInput) -> list[tuple[str, str]]:
    if inp.unauthenticated:
        return []
    out: list[tuple[str, str]] = []
    for name in sorted({n.lower() for n in inp.credential_headers}):
        if not re.match(r"^[a-z0-9-]{1,40}$", name):
            continue
        suffix = _CREDENTIAL_SUFFIX.get(name) or re.sub(r"[^A-Z0-9]+", "_", name.upper()).strip("_")
        display = "-".join(p.capitalize() for p in name.split("-")).replace("Api", "API")
        out.append((display, role_placeholder(inp.role, suffix)))
    return out or [("Cookie", role_placeholder(inp.role, "COOKIE"))]


def _unsafe(text: str, redactor: Redactor, forbidden: Iterable[str]) -> bool:
    if JWT_RE.search(text) or EMAIL_RE.search(text) or _UUID_ANY.search(text) or _LONG_HEX.search(text):
        return True
    if _LONG_DIGITS.search(text):
        return True
    if any(f and f in text for f in forbidden):
        return True
    try:
        return redactor.redact_text(text) != text
    except Exception:  # noqa: BLE001 - fail closed
        return True


def build_templates(inp: TemplateInput, redactor: Redactor) -> Templates:
    method = inp.method.upper() if re.match(r"^[A-Za-z]{3,10}$", inp.method) else "GET"
    scheme, host = _origin(inp.url)
    path = safe_path(inp.path_template)
    keys = sorted({_safe_key(k) for k in inp.query_keys if k})
    query = "&".join(f"{k}={VALUE}" for k in keys)
    target = path + (f"?{query}" if query else "")
    headers = _credential_lines(inp)
    body = body_skeleton(inp.request_key_paths, inp.graphql_operation) if method not in ("GET", "HEAD") else None
    media = inp.content_type.split(";", 1)[0].strip().lower()
    if body is not None:
        headers.append(("Content-Type", media if _MEDIA_TYPE.match(media) else "application/json"))
    curl = [f"curl -sS -X {method} '{scheme}://{host}{target}'"]
    curl += [f"  -H '{n}: {v}'" for n, v in headers]
    if body is not None:
        curl.append(f"  --data-raw '{body}'")
    curl_text = " \\\n".join(curl)
    http = [f"{method} {target} HTTP/1.1", f"Host: {host}", *(f"{n}: {v}" for n, v in headers)]
    http_text = "\n".join(http) + "\n" + (f"\n{body}" if body is not None else "")
    forbidden = tuple(inp.forbidden)
    return Templates(
        curl=TEMPLATE_UNAVAILABLE if _unsafe(curl_text, redactor, forbidden) else curl_text,
        http=TEMPLATE_UNAVAILABLE if _unsafe(http_text, redactor, forbidden) else http_text,
    )
