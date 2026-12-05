"""Streaming HAR 1.2 writer for browser capture.

Entries are written to disk as they arrive (only into the capture's temporary
directory), so memory stays flat on long runs. The output is a plain HAR that the
existing `import` pipeline reads; timestamps and timings are fixed placeholders so
the file carries no timing side channel and stays deterministic.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any, TextIO

from trafficdiff import __version__

MAX_RECORDED_BODY = 5 * 1024 * 1024  # larger bodies are recorded without content
_TEXT_MIME_HINTS = ("json", "text", "xml", "javascript", "html", "graphql", "x-www-form-urlencoded")
_FIXED_TIME = "1970-01-01T00:00:00.000Z"

HeaderList = list[tuple[str, str]]


def _headers(headers: HeaderList) -> list[dict[str, str]]:
    return [{"name": n, "value": v} for n, v in headers]


def _header(headers: HeaderList, name: str) -> str:
    for n, v in headers:
        if n.lower() == name:
            return v
    return ""


def _content(body: bytes | None, mime: str) -> dict[str, Any]:
    if body is None:
        return {"size": 0, "mimeType": mime}
    if len(body) > MAX_RECORDED_BODY:
        return {"size": len(body), "mimeType": mime, "comment": "body over capture limit; not recorded"}
    textual = any(h in mime.lower() for h in _TEXT_MIME_HINTS) or not mime
    if textual:
        try:
            return {"size": len(body), "mimeType": mime, "text": body.decode("utf-8")}
        except UnicodeDecodeError:
            pass
    return {"size": len(body), "mimeType": mime, "text": base64.b64encode(body).decode("ascii"),
            "encoding": "base64"}


def build_entry(
    method: str, url: str, request_headers: HeaderList, post_data: str | None,
    status: int, status_text: str, response_headers: HeaderList, body: bytes | None,
) -> dict[str, Any]:
    request: dict[str, Any] = {
        "method": method.upper(), "url": url, "httpVersion": "HTTP/1.1", "cookies": [],
        "headers": _headers(request_headers), "queryString": [], "headersSize": -1, "bodySize": -1,
    }
    if post_data is not None:
        request["postData"] = {"mimeType": _header(request_headers, "content-type"), "text": post_data}
    mime = _header(response_headers, "content-type")
    return {
        "startedDateTime": _FIXED_TIME, "time": 0,
        "request": request,
        "response": {
            "status": status, "statusText": status_text, "httpVersion": "HTTP/1.1", "cookies": [],
            "headers": _headers(response_headers), "content": _content(body, mime),
            "redirectURL": _header(response_headers, "location"), "headersSize": -1, "bodySize": -1,
        },
        "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0},
    }


class HarWriter:
    """Open a HAR file, append entries, close it. `close()` is idempotent."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.count = 0
        self._fh: TextIO | None = open(path, "w", encoding="utf-8", newline="\n")  # noqa: SIM115
        creator = json.dumps({"name": "trafficdiff-capture", "version": __version__})
        self._fh.write('{"log": {"version": "1.2", "creator": ' + creator + ', "pages": [], "entries": [\n')

    @property
    def closed(self) -> bool:
        return self._fh is None

    def add(self, entry: dict[str, Any]) -> None:
        if self._fh is None:
            raise ValueError("HAR writer is closed")
        self._fh.write((",\n" if self.count else "") + json.dumps(entry, ensure_ascii=False))
        self.count += 1

    def close(self) -> None:
        if self._fh is not None:
            try:
                self._fh.write("\n]}}\n")
            finally:
                self._fh.close()
                self._fh = None
