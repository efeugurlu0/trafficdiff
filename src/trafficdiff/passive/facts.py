"""Value-free passive facts, extracted in memory BEFORE Phase A redaction (v1.2).

Phase A redaction runs before storage, so cookie attributes, request values,
reflections and JWT claims are gone from SQLite. This module looks at the raw
exchange once, at import (and capture) time, and keeps only structure:

- `params`: URL-valued request parameters whose name looks like a redirect or fetch
  sink: location (query / form / json), a safe name, the value KIND (`abs_url`,
  `scheme_rel`, `rel_path`, `host`, `ip`), how its host relates to the request
  host (`same_host`, `same_site`, `cross_site`, `private_ip`, ...) and whether a
  3xx `Location` echoes it. Never the value or the host.
- `reflections`: a request value seen unescaped in an HTML / JS response: location,
  name, context (`html_text`, `attr`, `script`, `js`) and character class
  (`angle`, `quote`, `plain`). Never the value or a snippet.
- `cookies`: session-like `Set-Cookie` names (safe form) and their flags.
- `jwt`: per token location: alg, key-header NAMES (`jku`, `x5u`...), `kid` shape,
  whether `exp` is present and the lifetime in seconds (`exp - iat`).
- `exposure`: pattern IDs (`stack_trace:python`, `sql_error:oracle`,
  `internal_ip:private`, `sensitive_key:passwordhash` + a scrubbed JSON path).

`csp_fact` is also here but runs at read time on the stored response headers (CSP is not
redacted), so it works for captures imported before v1.2 too.

Anything that fails to parse is skipped silently (no error text, no value). The
caller treats any exception as a redaction failure (fail closed).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

from trafficdiff.importer import CapturedExchange
from trafficdiff.jwtmeta import _segment_json
from trafficdiff.observations import registrable_domain
from trafficdiff.passive import rules as R
from trafficdiff.redactor import JWT_RE
from trafficdiff.signals import is_high_entropy_token, safe_key

_HOSTNAME = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d{1,5})?$", re.I)
_ALG = re.compile(r"^[A-Za-z0-9+_-]{1,20}$")
_CTX_RANK = {"script": 3, "js": 3, "attr": 2, "html_text": 1}

SensitiveKey = Callable[[str], bool]


def _header_values(headers: Any, name: str) -> list[str]:
    out: list[str] = []
    for n, v in headers:
        if n.lower() == name:
            out.extend(x for x in str(v).split("\n") if x.strip())
    return out


def _name(name: str) -> str:
    return safe_key(name)[: R.MAX_NAME] or "?"


def _mime(ex: CapturedExchange) -> str:
    return (ex.response_mime or "").lower()


def _is_html(ex: CapturedExchange) -> bool:
    return any(m in _mime(ex) for m in R.HTML_MIMES)


def _is_js(ex: CapturedExchange) -> bool:
    return any(m in _mime(ex) for m in R.JS_MIMES)


# --- request values ---------------------------------------------------------------------------

def _json_leaves(data: Any, depth: int = 0) -> Iterator[tuple[str, str]]:
    if depth > R.MAX_JSON_DEPTH:
        return
    if isinstance(data, dict):
        for k, v in data.items():
            if isinstance(v, str):
                yield str(k), v
            elif isinstance(v, dict | list):
                yield from _json_leaves(v, depth + 1)
    elif isinstance(data, list):
        for v in data:
            yield from _json_leaves(v, depth + 1)


def request_values(ex: CapturedExchange) -> list[tuple[str, str, str]]:
    """(location, name, raw value) for query, form and JSON string leaves (bounded)."""
    out: list[tuple[str, str, str]] = []
    try:
        query = urlsplit(ex.url).query
    except ValueError:
        query = ""
    out += [("query", k, v) for k, v in parse_qsl(query, keep_blank_values=False)]
    body = ex.request_body
    if body:
        mime = (ex.request_mime or "").lower()
        text = body.strip()
        if "x-www-form-urlencoded" in mime:
            out += [("form", k, v) for k, v in parse_qsl(text, keep_blank_values=False)]
        elif "json" in mime or text[:1] in ("{", "["):
            try:
                data = json.loads(text)
            except (ValueError, RecursionError):
                data = None
            out += [("json", k, v) for k, v in _json_leaves(data)][: R.MAX_VALUES]
    return out[: R.MAX_VALUES]


# --- URL-valued parameters ------------------------------------------------------------------

def value_kind(value: str) -> tuple[str, str | None]:
    """(kind, host) of a parameter value; host stays in memory only."""
    v = value.strip()
    if v.lower().startswith(("http%3a", "https%3a", "%2f%2f")):
        v = unquote(v)
    low = v.lower()
    try:
        if low.startswith(("http://", "https://")):
            return "abs_url", (urlsplit(v).hostname or "").lower() or None
        if low.startswith(("//", "/\\", "\\\\")):
            return "scheme_rel", (urlsplit("http:" + v.replace("\\", "/")).hostname or "").lower() or None
    except ValueError:
        return "other", None
    if v.startswith("/"):
        return "rel_path", None
    hostpart = v.split(":", 1)[0]
    if R.private_ip_class(hostpart):
        return "ip", hostpart
    if _HOSTNAME.match(v):
        return "host", hostpart.lower()
    return "other", None


def host_relation(host: str | None, request_host: str) -> str:
    if not host:
        return "none"
    cls = R.private_ip_class(host)
    if cls is not None:
        return f"{cls}_ip"
    req = request_host.lower().split(":", 1)[0]
    if host == req:
        return "same_host"
    if registrable_domain(host) == registrable_domain(req):
        return "same_site"
    return "cross_site"


def _location_echo(ex: CapturedExchange, value: str, kind: str, host: str | None) -> str:
    if not 300 <= ex.status_code < 400:
        return "none"
    locs = _header_values(ex.response_headers, "location")
    if not locs:
        return "none"
    try:
        target = urljoin(ex.url, locs[0].strip())
        t = urlsplit(target)
    except ValueError:
        return "none"
    v = value.strip()
    if v.lower().startswith(("http%3a", "https%3a", "%2f%2f")):
        v = unquote(v)
    if kind == "abs_url" and target.startswith(v):
        return "full"
    if kind == "scheme_rel" and target.split(":", 1)[-1].startswith(v.replace("\\", "/")):
        return "full"
    if kind == "rel_path" and (t.hostname or "").lower() == ex.host.lower().split(":", 1)[0] \
            and len(v) > 1 and (t.path + (f"?{t.query}" if t.query else "")).startswith(v):
        return "full"
    if host and (t.hostname or "").lower() == host:
        return "host"
    return "none"


def _param_facts(ex: CapturedExchange, values: list[tuple[str, str, str]], sensitive: SensitiveKey
                 ) -> list[dict[str, Any]]:
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for loc, name, value in values:
        redirect, fetch = R.is_redirect_name(name), R.is_fetch_name(name)
        if not (redirect or fetch) or sensitive(name) or JWT_RE.search(value):
            continue
        kind, host = value_kind(value)
        if kind == "other":
            continue
        key = (loc, _name(name))
        if key in out:
            continue
        out[key] = {
            "loc": loc, "name": key[1], "kind": kind,
            "rel": "same_host" if kind == "rel_path" else host_relation(host, ex.host),
            "echo": _location_echo(ex, value, kind, host),
            "redirect": redirect, "fetch": fetch,
        }
        if len(out) >= R.MAX_PARAM_FACTS:
            break
    return [out[k] for k in sorted(out)]


# --- reflection ---------------------------------------------------------------------------

def _context(body: str, low: str, idx: int, js: bool) -> str:
    if js:
        return "js"
    s_open, s_close = low.rfind("<script", 0, idx), low.rfind("</script", 0, idx)
    if s_open != -1 and s_open > s_close:
        return "script"
    if body.rfind("<", 0, idx) > body.rfind(">", 0, idx):
        return "attr"
    return "html_text"


def _chars(value: str) -> str:
    angle = any(c in value for c in "<>")
    quote = any(c in value for c in "\"'`")
    if angle and quote:
        return "angle+quote"
    return "angle" if angle else "quote" if quote else "plain"


def _reflection_facts(ex: CapturedExchange, values: list[tuple[str, str, str]], sensitive: SensitiveKey
                      ) -> list[dict[str, Any]]:
    if 300 <= ex.status_code < 400 or not ex.response_body:
        return []
    html, js = _is_html(ex), _is_js(ex)
    if not (html or js):
        return []
    body = ex.response_body[: R.MAX_BODY_SCAN]
    low = body.lower()
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for loc, name, value in values:
        if sensitive(name) or JWT_RE.search(value) or not R.reflectable(value):
            continue
        v = value.strip()
        key = (loc, _name(name))
        best, start, seen = None, 0, 0
        while seen < 20:
            idx = body.find(v, start)
            if idx < 0:
                break
            ctx = _context(body, low, idx, js)
            if best is None or _CTX_RANK[ctx] > _CTX_RANK[best]:
                best = ctx
            start, seen = idx + 1, seen + 1
        if best is None:
            continue
        prev = out.get(key)
        fact = {"loc": loc, "name": key[1], "ctx": best, "chars": _chars(v)}
        if prev is None or _CTX_RANK[best] > _CTX_RANK[prev["ctx"]]:
            out[key] = fact
    return [out[k] for k in sorted(out)][: R.MAX_PARAM_FACTS]


# --- cookies ------------------------------------------------------------------------------

def _deleting(value: str, attrs: dict[str, str]) -> bool:
    if value in ("", '""', "deleted"):
        return True
    age = attrs.get("max-age")
    if age is not None:
        try:
            if int(age) <= 0:
                return True
        except ValueError:
            pass
    exp = attrs.get("expires")
    if exp:
        try:
            when = parsedate_to_datetime(exp)
            if when.tzinfo is None:
                when = when.replace(tzinfo=UTC)
            return when < datetime.now(UTC)
        except (TypeError, ValueError, IndexError, OverflowError):
            return False
    return False


def session_basis(name: str, value: str) -> str | None:
    n = R.norm_name(name)
    if "csrf" in n or "xsrf" in n:  # CSRF cookies are meant to be readable by script
        return None
    if n in R.SESSION_COOKIE_NAMES or n.endswith("sid") or any(w in n for w in R.SESSION_COOKIE_WORDS[:-1]):
        return "name"
    if JWT_RE.fullmatch(value) or is_high_entropy_token(value):
        return "value"
    return None


def _cookie_facts(ex: CapturedExchange) -> list[dict[str, Any]]:
    https = ex.url.lower().startswith("https://")
    out: dict[str, dict[str, Any]] = {}
    for raw in _header_values(ex.response_headers, "set-cookie"):
        parts = [p.strip() for p in raw.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name, _, value = parts[0].partition("=")
        name, value = name.strip(), value.strip()
        attrs: dict[str, str] = {}
        for p in parts[1:]:
            k, _, v = p.partition("=")
            attrs[k.strip().lower()] = v.strip()
        if not name or _deleting(value, attrs):
            continue
        basis = session_basis(name, value)
        if basis is None:
            continue
        ss = attrs.get("samesite")
        samesite = "absent" if ss is None else ss.lower() if ss.lower() in ("lax", "strict", "none") else "other"
        safe = _name(name)
        out.setdefault(safe, {
            "name": safe, "basis": basis, "httponly": "httponly" in attrs, "secure": "secure" in attrs,
            "samesite": samesite, "https": https,
        })
        if len(out) >= R.MAX_COOKIE_FACTS:
            break
    return [out[k] for k in sorted(out)]


# --- JWT ------------------------------------------------------------------------------------

def jwt_facts_of(token: str, location: str) -> dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header = _segment_json(parts[0])
    if not isinstance(header, dict):
        return None
    payload = _segment_json(parts[1])
    payload = payload if isinstance(payload, dict) else {}
    alg = header.get("alg")
    kid = header.get("kid")
    if not isinstance(kid, str):
        kid_shape = "absent" if kid is None else "other"
    elif "://" in kid:
        kid_shape = "url"
    elif "/" in kid or "\\" in kid or ".." in kid:
        kid_shape = "path"
    else:
        kid_shape = "plain"
    exp, iat = payload.get("exp"), payload.get("iat")
    num = (int, float)
    lifetime = int(exp - iat) if isinstance(exp, num) and isinstance(iat, num) and not isinstance(exp, bool) \
        and not isinstance(iat, bool) else None
    return {
        "loc": location,
        "alg": alg if isinstance(alg, str) and _ALG.match(alg) else "unknown",
        "key_hints": sorted(h for h in R.JWT_KEY_HEADERS if h in header),
        "kid_shape": kid_shape,
        "exp": isinstance(exp, num) and not isinstance(exp, bool),
        "lifetime": lifetime,
    }


def _jwt_facts(ex: CapturedExchange) -> list[dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}

    def scan(text: str | None, location: str) -> None:
        if not text:
            return
        for m in JWT_RE.finditer(text[: R.MAX_BODY_SCAN]):
            if len(found) >= R.MAX_JWT_FACTS:
                return
            meta = jwt_facts_of(m.group(0), location)
            if meta is not None:
                found.setdefault(json.dumps(meta, sort_keys=True), meta)

    for name, value in ex.request_headers:
        scan(value, f"request_header:{name.lower()[:64]}")
    scan(ex.url, "request_url")
    scan(ex.request_body, "request_body")
    for name, value in ex.response_headers:
        scan(value, f"response_header:{name.lower()[:64]}")
    scan(ex.response_body, "response_body")
    return [found[k] for k in sorted(found)]


# --- data exposure ----------------------------------------------------------------------------

def _sensitive_paths(data: Any, path: str = "$", depth: int = 0, out: list[tuple[str, str]] | None = None
                     ) -> list[tuple[str, str]]:
    out = [] if out is None else out
    if depth > R.MAX_JSON_DEPTH or len(out) >= R.MAX_EXPOSURE_FACTS:
        return out
    if isinstance(data, dict):
        for k, v in data.items():
            child = f"{path}.{safe_key(str(k))}"[:200]
            norm = R.norm_name(str(k))
            if norm in R.SENSITIVE_RESPONSE_KEYS and _has_value(v):
                out.append((norm, child))
            elif isinstance(v, dict | list):
                _sensitive_paths(v, child, depth + 1, out)
    elif isinstance(data, list):
        for v in data[:50]:
            _sensitive_paths(v, f"{path}[]", depth + 1, out)
    return out


def _has_value(v: Any) -> bool:
    if isinstance(v, bool) or v is None:
        return False
    if isinstance(v, int | float):
        return True
    return isinstance(v, str) and bool(v.strip()) and not R.MASKED_VALUE.match(v.strip())


def _exposure_facts(ex: CapturedExchange) -> list[dict[str, Any]]:
    mime = _mime(ex)
    if not ex.response_body or not any(m in mime for m in R.EXPOSURE_MIMES):
        return []
    body = ex.response_body[: R.MAX_BODY_SCAN]
    out: dict[str, dict[str, Any]] = {}
    for pid, _conf, rx in R.EXPOSURE_PATTERNS:
        if rx.search(body):
            out[pid] = {"pattern": pid}
    if R.private_ip_class(ex.host.split(":", 1)[0]) is None:  # an internal host naming itself is expected
        for cls in sorted(R.private_ips_in(body)):
            out[f"internal_ip:{cls}"] = {"pattern": f"internal_ip:{cls}"}
    if "json" in mime:
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            data = None
        for norm, path in _sensitive_paths(data):
            out.setdefault(f"sensitive_key:{norm}|{path}", {"pattern": f"sensitive_key:{norm}", "path": path})
    return [out[k] for k in sorted(out)][: R.MAX_EXPOSURE_FACTS]


# --- CSP --------------------------------------------------------------------------------------

def csp_issues(policy: str) -> list[str]:
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.strip().lower().split()
        if tokens:
            directives.setdefault(tokens[0], tokens[1:])
    script = directives.get("script-src", directives.get("default-src"))
    if script is None:
        return ["no_script_directive"]
    issues = []
    has_nonce = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or s == "'strict-dynamic'"
                    for s in script)
    if "'unsafe-inline'" in script and not has_nonce:
        issues.append("unsafe_inline")
    if "'unsafe-eval'" in script:
        issues.append("unsafe_eval")
    if any(s in ("*", "http:", "https:") for s in script):
        issues.append("wildcard_source")
    if "data:" in script:
        issues.append("data_scheme")
    return issues


def csp_fact(ex: CapturedExchange) -> dict[str, Any] | None:
    if not _is_html(ex):
        return None
    enforced = _header_values(ex.response_headers, "content-security-policy")
    if not enforced:
        ro = _header_values(ex.response_headers, "content-security-policy-report-only")
        return {"state": "report_only" if ro else "absent", "issues": []}
    # several policies are all enforced: only issues every policy shares remain
    sets = [set(csp_issues(p)) for p in enforced]
    issues = sorted(set.intersection(*sets))
    return {"state": "permissive" if issues else "strict", "issues": issues}


# --- entry point ------------------------------------------------------------------------------

def extract_facts(ex: CapturedExchange, sensitive: SensitiveKey) -> dict[str, Any]:
    """All value-free facts of one raw exchange; empty sections are left out."""
    from trafficdiff.passive.surface import surface_facts

    values = request_values(ex)
    facts: dict[str, Any] = {
        "params": _param_facts(ex, values, sensitive),
        "reflections": _reflection_facts(ex, values, sensitive),
        "cookies": _cookie_facts(ex),
        "jwt": _jwt_facts(ex),
        "exposure": _exposure_facts(ex),
    }
    facts.update(surface_facts(ex, values, sensitive))  # v1.3 (FACTS_VERSION 2)
    return {k: v for k, v in facts.items() if v}
