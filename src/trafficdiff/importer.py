"""Module 2 — importer: pure HAR (.har) and Burp Suite XML parsers with strict scope filtering.

No redaction happens here; the CLI wires importer -> redactor -> storage.
Both formats produce the same `CapturedExchange`, so scope filtering, Phase A
redaction and storage are identical whatever the source. Request bodies are
kept in memory only (excluded from `model_dump`); storage never receives them.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import json
import logging
import re
import xml.etree.ElementTree as ET  # noqa: N817  (DTDs are stripped before parsing)
import zlib
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qsl, urlencode, urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from trafficdiff.config import HostMatcher

log = logging.getLogger(__name__)

Header = tuple[str, str]
CaptureFormat = Literal["har", "burp-xml"]
FORMATS: tuple[str, ...] = ("har", "burp-xml")


class CaptureImportError(ValueError):
    """Raised when a capture file cannot be read or has the wrong format."""


class HarImportError(CaptureImportError):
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
    # In-memory only: excluded from model_dump() and never written to SQLite.
    request_body: str | None = Field(default=None, exclude=True)
    request_mime: str = Field(default="", exclude=True)
    # Derived after Phase A redaction (cli): structural, value-free.
    graphql_operation: str | None = None
    request_key_paths: tuple[str, ...] = ()
    # v2 identity model (cli / storage): keyed resource hash and value-free JWT structure
    concrete_resource_hash: str | None = None
    jwt_metadata: tuple[dict[str, Any], ...] = ()
    # v1.2 value-free passive facts (extracted pre-redaction; see passive/facts.py); 0 = none extracted
    passive_facts: dict[str, Any] = Field(default_factory=dict)
    facts_version: int = 0


class ImportResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    source_file: str
    exchanges: tuple[CapturedExchange, ...]
    skipped_out_of_scope: int
    skipped_invalid: int


def safe_reason(exc: Exception) -> str:
    """Log-safe reason for a skipped entry: pydantic errors echo input values, so they are summarized."""
    if isinstance(exc, ValidationError):
        return "invalid field values"
    if isinstance(exc, UnicodeDecodeError):
        return f"cannot decode bytes as {exc.encoding}"
    return str(exc)[:200]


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
    req_body, req_mime = _post_data(req.get("postData"))
    req_headers = _headers(req.get("headers"))

    return CapturedExchange(
        method=method.upper(),
        url=url,
        host=host,
        path=parts.path or "/",
        query_keys=tuple(sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})),
        status_code=status,
        request_headers=req_headers,
        response_headers=_headers(resp.get("headers")),
        response_mime=mime if isinstance(mime, str) else "",
        response_body=body,
        request_body=req_body,
        request_mime=req_mime or _header_value(req_headers, "content-type"),
    )


def _post_data(post: Any) -> tuple[str | None, str]:
    """HAR `request.postData` -> (text, mimeType). `params` are re-encoded when `text` is absent."""
    if not isinstance(post, dict):
        return None, ""
    mime = post.get("mimeType", "")
    mime = mime if isinstance(mime, str) else ""
    text = post.get("text")
    if isinstance(text, str):
        return text, mime
    params = post.get("params")
    if isinstance(params, list):
        pairs = [(str(p.get("name", "")), str(p.get("value", "")))
                 for p in params if isinstance(p, dict) and p.get("name") is not None]
        if pairs:
            return urlencode(pairs), mime
    return None, mime


def _header_value(headers: tuple[Header, ...], name: str) -> str:
    for n, v in headers:
        if n.lower() == name:
            return v
    return ""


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
            log.warning("skipping HAR entry %d in %s: %s", i, p.name, safe_reason(exc))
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


# --- Burp Suite "Save items" XML ----------------------------------------------------------

class BurpImportError(CaptureImportError):
    """Raised when a file is not a safe, readable Burp Suite XML export."""


MAX_DECODED_BODY = 50 * 1024 * 1024  # decompression cap (gzip/deflate bombs)
_XML_ENCODING_RE = re.compile(rb"""^<\?xml[^>]*?encoding\s*=\s*["']([A-Za-z0-9._-]+)["']""")
_SAFE_DECL_RE = re.compile(r"<!(?:ELEMENT|ATTLIST)\s(?:[^<>\"']|\"[^\"]*\"|'[^']*')*>")
_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)


def _decode_xml_bytes(raw: bytes) -> str:
    if raw.startswith(codecs.BOM_UTF8):
        return raw[len(codecs.BOM_UTF8):].decode("utf-8")
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16")
    m = _XML_ENCODING_RE.match(raw.lstrip())
    return raw.decode(m.group(1).decode("ascii") if m else "utf-8")


def _doctype_end(text: str, start: int) -> int:
    """Index just past the `>` closing the DOCTYPE at `start` (quotes, comments, `[...]` aware)."""
    i, depth, n = start + len("<!DOCTYPE"), 0, len(text)
    while i < n:
        if text.startswith("<!--", i):
            j = text.find("-->", i + 4)
            if j < 0:
                break
            i = j + 3
            continue
        c = text[i]
        if c in "\"'":
            j = text.find(c, i + 1)
            if j < 0:
                break
            i = j + 1
            continue
        if c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
        elif c == ">" and depth <= 0:
            return i + 1
        i += 1
    raise BurpImportError("unterminated DOCTYPE declaration")


def check_doctype(decl: str) -> None:
    """Accept only an internal subset of ELEMENT/ATTLIST declarations (what Burp writes).

    Entity declarations, parameter-entity references, external DTDs (SYSTEM/PUBLIC)
    and any other declaration are rejected: nothing is ever expanded or resolved.
    """
    if re.search(r"<!\s*ENTITY", decl, re.I):
        raise BurpImportError("refusing XML with <!ENTITY declarations (entity expansion / XXE)")
    head, bracket, subset = decl.partition("[")
    if re.search(r"\b(SYSTEM|PUBLIC)\b", head, re.I):
        raise BurpImportError("refusing XML that references an external DTD")
    body = _COMMENT_RE.sub("", subset.rsplit("]", 1)[0] if bracket else "")
    if "%" in body:
        raise BurpImportError("refusing XML with parameter-entity references in the DTD")
    if _SAFE_DECL_RE.sub("", body).strip():
        raise BurpImportError("refusing XML with unsupported DTD declarations")


def strip_prolog(text: str) -> str:
    """Remove XML declaration and a validated DOCTYPE so the parser never sees a DTD."""
    i, out = 0, []
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if text.startswith("<?", i):
            j = text.find("?>", i)
            if j < 0:
                raise BurpImportError("unterminated processing instruction")
            if not text.startswith("<?xml", i) or text[i + 5:i + 6].isalnum():
                out.append(text[i:j + 2])  # keep non-declaration PIs
            i = j + 2
            continue
        if text.startswith("<!--", i):
            j = text.find("-->", i + 4)
            if j < 0:
                raise BurpImportError("unterminated comment")
            i = j + 3
            continue
        if text.startswith("<!DOCTYPE", i):
            end = _doctype_end(text, i)
            check_doctype(text[i:end])
            i = end
            continue
        if text.startswith("<!", i):
            raise BurpImportError("refusing XML with an unexpected declaration before the root element")
        break
    return "".join(out) + text[i:]


def _el_text(item: ET.Element, tag: str) -> str:
    el = item.find(tag)
    return (el.text or "").strip() if el is not None else ""


def _payload(el: ET.Element | None) -> bytes | None:
    if el is None or not el.text:
        return None
    if el.get("base64", "").lower() == "true":
        try:
            return base64.b64decode("".join(el.text.split()), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"invalid base64 payload: {exc}") from exc
    return el.text.encode("utf-8")


def _split_http(raw: bytes) -> tuple[str, tuple[Header, ...], bytes]:
    for sep in (b"\r\n\r\n", b"\n\n"):
        idx = raw.find(sep)
        if idx >= 0:
            head, body = raw[:idx], raw[idx + len(sep):]
            break
    else:
        head, body = raw, b""
    lines = head.decode("iso-8859-1").splitlines()
    if not lines or not lines[0].strip():
        raise ValueError("empty HTTP message")
    headers: list[Header] = []
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if colon and name.strip():
            headers.append((name.strip(), value.strip()))
    return lines[0].strip(), tuple(headers), body


def _dechunk(data: bytes) -> bytes:
    out, i = bytearray(), 0
    while True:
        end = data.find(b"\r\n", i)
        if end < 0:
            raise ValueError("bad chunk")
        size = int(data[i:end].split(b";", 1)[0].strip() or b"0", 16)
        if size == 0:
            return bytes(out)
        out += data[end + 2:end + 2 + size]
        i = end + 2 + size + 2


def _decompress(data: bytes, wbits: int) -> bytes | None:
    d = zlib.decompressobj(wbits)
    out = d.decompress(data, MAX_DECODED_BODY)
    return None if d.unconsumed_tail else out


def _http_body(body: bytes, headers: tuple[Header, ...]) -> str | None:
    if not body:
        return None
    if "chunked" in _header_value(headers, "transfer-encoding").lower():
        try:
            body = _dechunk(body)
        except ValueError:
            pass
    encoding = _header_value(headers, "content-encoding").lower().strip()
    if encoding:
        try:
            if encoding in ("gzip", "x-gzip"):
                decoded = _decompress(body, 16 + zlib.MAX_WBITS)
            elif encoding == "deflate":
                try:
                    decoded = _decompress(body, zlib.MAX_WBITS)
                except zlib.error:
                    decoded = _decompress(body, -zlib.MAX_WBITS)
            elif encoding == "identity":
                decoded = body
            else:
                log.warning("unsupported content-encoding %r; body dropped", encoding)
                return None
        except zlib.error:
            log.warning("cannot decompress %s body; body dropped", encoding)
            return None
        if decoded is None:
            log.warning("decompressed body exceeds %d bytes; body dropped", MAX_DECODED_BODY)
            return None
        body = decoded
    return body.decode("utf-8", errors="replace") or None


def _burp_url(item: ET.Element) -> str:
    url = _el_text(item, "url")
    if url:
        return url
    proto, host, port, path = (_el_text(item, t) for t in ("protocol", "host", "port", "path"))
    if not (proto and host):
        return ""
    default = {"http": "80", "https": "443"}.get(proto.lower())
    netloc = host if not port or port == default else f"{host}:{port}"
    return f"{proto.lower()}://{netloc}{path or '/'}"


def _parse_burp_item(item: ET.Element, matcher: HostMatcher) -> CapturedExchange | None:
    url = _burp_url(item)
    if not url:
        raise ValueError("item lacks url")
    req_raw = _payload(item.find("request"))
    method = _el_text(item, "method")
    req_headers: tuple[Header, ...] = ()
    req_body: str | None = None
    if req_raw:
        line, req_headers, raw_body = _split_http(req_raw)
        method = method or line.split(" ", 1)[0]
        req_body = _http_body(raw_body, req_headers)
    if not method:
        raise ValueError("item lacks method")

    if not matcher.is_url_allowed(url):
        return None
    parts = urlsplit(url)
    host = matcher.normalize_host(parts.hostname or "")
    if host is None:
        return None

    resp_raw = _payload(item.find("response"))
    if not resp_raw:
        raise ValueError("item has no response")
    line, resp_headers, raw_body = _split_http(resp_raw)
    fields = line.split()
    status_text = fields[1] if len(fields) > 1 and fields[0].upper().startswith("HTTP/") else _el_text(item, "status")
    if not status_text.isdigit() or not 100 <= int(status_text) <= 599:
        raise ValueError("response lacks a valid status code")

    return CapturedExchange(
        method=method.upper(),
        url=url,
        host=host,
        path=parts.path or "/",
        query_keys=tuple(sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})),
        status_code=int(status_text),
        request_headers=req_headers,
        response_headers=resp_headers,
        response_mime=_header_value(resp_headers, "content-type"),
        response_body=_http_body(raw_body, resp_headers),
        request_body=req_body,
        request_mime=_header_value(req_headers, "content-type"),
    )


def _repair_line_endings(text: str) -> str:
    """Undo Windows text-mode double translation of CRLF.

    The file is read as bytes, so Python never translates newlines here. XML
    end-of-line handling then turns CRLF and lone CR into LF, which
    `_split_http` handles. A file saved through a text-mode writer on Windows
    can hold `\r\r\n` instead of `\r\n`; XML would read that as two line
    breaks and split plain (base64="false") HTTP messages at the first header.
    """
    return text.replace("\r\r\n", "\r\n")


def import_burp_xml(path: str | Path, matcher: HostMatcher) -> ImportResult:
    """Parse a Burp Suite "Save items" XML export (base64 or plain payloads).

    XML safety: the prolog is checked before parsing; ENTITY declarations,
    external DTDs and parameter entities are rejected, and the (ELEMENT/ATTLIST
    only) DOCTYPE is stripped, so ElementTree never processes a DTD.
    """
    p = Path(path)
    try:
        text = strip_prolog(_repair_line_endings(_decode_xml_bytes(p.read_bytes())))
        root = ET.fromstring(text)
    except BurpImportError as exc:
        raise BurpImportError(f"cannot read Burp XML {p}: {exc}") from exc
    except (OSError, UnicodeDecodeError, LookupError, ET.ParseError) as exc:
        raise BurpImportError(f"cannot read Burp XML {p}: {exc}") from exc
    if root.tag != "items":
        raise BurpImportError(f"{p} is not a Burp Suite XML export (root <{root.tag}>, expected <items>)")

    exchanges: list[CapturedExchange] = []
    out_of_scope = invalid = 0
    for i, item in enumerate(root.findall("item")):
        try:
            ex = _parse_burp_item(item, matcher)
        except (ValueError, UnicodeDecodeError) as exc:
            invalid += 1
            log.warning("skipping Burp item %d in %s: %s", i, p.name, safe_reason(exc))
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


# --- format detection ---------------------------------------------------------------------

def detect_format(path: str | Path) -> CaptureFormat:
    """`.har` -> har, `.xml` -> burp-xml; otherwise sniff the first non-blank byte."""
    p = Path(path)
    suffix = p.suffix.lower()
    if suffix == ".har":
        return "har"
    if suffix == ".xml":
        return "burp-xml"
    try:
        with p.open("rb") as fh:
            head = fh.read(4096)
    except OSError as exc:
        raise CaptureImportError(f"cannot read {p}: {exc}") from exc
    for bom in (codecs.BOM_UTF8, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE):
        if head.startswith(bom):
            head = head[len(bom):].replace(b"\x00", b"")
            break
    first = head.lstrip()[:1]
    if first == b"{":
        return "har"
    if first == b"<":
        return "burp-xml"
    raise CaptureImportError(f"cannot detect the format of {p}; pass --format har|burp-xml")


def import_capture(path: str | Path, matcher: HostMatcher, fmt: str = "auto") -> ImportResult:
    """Import a HAR or Burp XML file (`fmt`: auto, har, burp-xml)."""
    if fmt == "auto":
        fmt = detect_format(path)
    if fmt == "har":
        return import_har(path, matcher)
    if fmt == "burp-xml":
        return import_burp_xml(path, matcher)
    raise CaptureImportError(f"unknown format {fmt!r}; use one of: auto, {', '.join(FORMATS)}")
