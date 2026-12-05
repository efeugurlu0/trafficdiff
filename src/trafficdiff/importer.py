"""Module 2 — importer: pure HAR (.har) parser with strict scope filtering.

No redaction happens here; the CLI wires importer -> redactor -> storage.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from pydantic import BaseModel, ConfigDict

from trafficdiff.config import HostMatcher

log = logging.getLogger(__name__)

Header = tuple[str, str]


class HarImportError(ValueError):
    """Raised when a file is not a readable HAR document."""


class CapturedExchange(BaseModel):
    """One in-scope request/response pair, body decoded but NOT redacted."""

    model_config = ConfigDict(frozen=True)

    method: str
    url: str
    host: str
    path: str
    query_keys: tuple[str, ...]
    status_code: int
    request_headers: tuple[Header, ...]
    response_headers: tuple[Header, ...]
    response_mime: str
    response_body: str | None


class ImportResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    source_file: str
    exchanges: tuple[CapturedExchange, ...]
    skipped_out_of_scope: int
    skipped_invalid: int


def _headers(raw: Any) -> tuple[Header, ...]:
    if not isinstance(raw, list):
        return ()
    out: list[Header] = []
    for h in raw:
        if isinstance(h, dict) and isinstance(h.get("name"), str):
            value = h.get("value", "")
            out.append((h["name"], value if isinstance(value, str) else str(value)))
    return tuple(out)


def decode_content(content: Any) -> str | None:
    """Decode HAR `response.content` to text.

    Returns None when `text` is missing. Raises ValueError on corrupted base64.
    """
    if not isinstance(content, dict):
        return None
    text = content.get("text")
    if text is None:
        return None
    if not isinstance(text, str):
        raise ValueError("content.text is not a string")
    if content.get("encoding") == "base64":
        try:
            raw = base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"invalid base64 body: {exc}") from exc
        return raw.decode("utf-8", errors="replace")
    return text


def _parse_entry(entry: Any, matcher: HostMatcher) -> CapturedExchange | None:
    """Return an exchange, None if out of scope; raise ValueError if malformed."""
    if not isinstance(entry, dict):
        raise ValueError("entry is not an object")
    req, resp = entry.get("request"), entry.get("response")
    if not isinstance(req, dict) or not isinstance(resp, dict):
        raise ValueError("entry lacks request/response")
    url, method = req.get("url"), req.get("method")
    if not isinstance(url, str) or not isinstance(method, str) or not method:
        raise ValueError("request lacks url/method")

    if not matcher.is_url_allowed(url):
        return None

    parts = urlsplit(url)
    host = matcher.normalize_host(parts.hostname or "")
    if host is None:  # defensive: is_url_allowed already guarantees this
        return None

    status = resp.get("status")
    if not isinstance(status, int) or isinstance(status, bool):
        raise ValueError("response lacks integer status")

    content = resp.get("content")
    body = decode_content(content)
    mime = content.get("mimeType", "") if isinstance(content, dict) else ""

    return CapturedExchange(
        method=method.upper(),
        url=url,
        host=host,
        path=parts.path or "/",
        query_keys=tuple(sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})),
        status_code=status,
        request_headers=_headers(req.get("headers")),
        response_headers=_headers(resp.get("headers")),
        response_mime=mime if isinstance(mime, str) else "",
        response_body=body,
    )


def import_har(path: str | Path, matcher: HostMatcher) -> ImportResult:
    """Parse a HAR file, keeping only in-scope, well-formed entries."""
    p = Path(path)
    try:
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HarImportError(f"cannot read HAR {p}: {exc}") from exc
    entries = doc.get("log", {}).get("entries") if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        raise HarImportError(f"{p} is not a HAR file (missing log.entries)")

    exchanges: list[CapturedExchange] = []
    out_of_scope = invalid = 0
    for i, entry in enumerate(entries):
        try:
            ex = _parse_entry(entry, matcher)
        except ValueError as exc:
            invalid += 1
            log.warning("skipping HAR entry %d in %s: %s", i, p.name, exc)
            continue
        if ex is None:
            out_of_scope += 1
            continue
        exchanges.append(ex)

    return ImportResult(
        source_file=str(p),
        exchanges=tuple(exchanges),
        skipped_out_of_scope=out_of_scope,
        skipped_invalid=invalid,
    )
