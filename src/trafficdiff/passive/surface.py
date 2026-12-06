"""Critical attack-surface radar (v1.3): value-free surface facts + five sink detectors.

Facts (`passive_facts`, FACTS_VERSION 2) are extracted from the raw exchange in memory,
before Phase A redaction, next to the v1.2 facts. They hold names, buckets and booleans:

- `uploads`: multipart file parts: field name (safe form), file extension from an
  allowlist (else `other` / `none`) and a content-type bucket. Never a file name.
- `file_params`: parameters named like a file / path (`file`, `path`, `template`, ...)
  with a value-kind bucket (`traversal`, `path`, `filename`). Never the value.
- `xml`: request body kind (`xml`, `soap`, `svg`), `doctype` / `entity` presence, `wsdl`.
- `oauth`: `response_type` bucket, presence of `state` / PKCE / `nonce` / `client_id`,
  `redirect_uri` scheme bucket, SAML message kind, `grant_type` bucket.
- `graphql`: operation type, introspection query / response, field suggestions, errors.
- `url_params`: other request parameters whose value is an absolute URL (name, location,
  kind, host relation), for renderer sinks; v1.2 `params` already covers redirect / fetch names.
- `html_params`: names of request parameters whose value carries an HTML tag.

Detectors run at read time like the v1.2 ones (deduplicated `ps_` findings, max R2).
Parts that only need stored data (OAuth query keys, GraphQL introspection / suggestion
text in the stored response) also work on databases imported before v1.3.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from trafficdiff.importer import CapturedExchange
from trafficdiff.passive import rules as R
from trafficdiff.signals import WRITE_METHODS, safe_key

# --- vocabulary -------------------------------------------------------------------------------

UPLOAD_WORDS = frozenset({"upload", "uploads", "import", "imports", "attachment", "attachments", "document",
                          "documents", "file", "files", "media", "avatar", "avatars", "bulk", "csv", "xlsx",
                          "batch", "ingest", "restore"})
EXPORT_WORDS = frozenset({"export", "exports", "download", "downloads", "backup", "backups", "dump"})
RISKY_EXTENSIONS = frozenset({"svg", "xml", "html", "htm", "xhtml", "zip", "tar", "gz", "tgz", "7z", "rar", "jar",
                              "war", "docx", "xlsx", "pptx", "odt", "ods", "epub", "xsl", "xslt", "dtd", "php",
                              "jsp", "aspx", "phtml", "shtml"})
KNOWN_EXTENSIONS = RISKY_EXTENSIONS | frozenset({
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "heic", "pdf", "txt", "csv", "json", "doc", "xls", "ppt",
    "mp4", "mov", "mp3", "wav", "md", "rtf", "yaml", "yml", "log"})
FILE_PARAM_NAMES = frozenset({"file", "filename", "filepath", "path", "filePath", "template", "templatename",
                              "doc", "document", "download", "attachment", "include", "inc", "folder", "dir",
                              "directory", "page", "view", "layout", "resource", "asset", "report"})
RENDER_WORDS = frozenset({"pdf", "render", "renderer", "rendering", "screenshot", "screenshots", "preview",
                          "previews", "thumbnail", "thumbnails", "thumb", "webhook", "webhooks", "fetch", "proxy",
                          "import", "unfurl", "oembed", "convert", "converter", "print", "export", "crawl",
                          "capture", "snapshot", "html2pdf", "pdfgen", "og", "linkpreview", "embed"})
HTML_RENDER_WORDS = frozenset({"pdf", "render", "renderer", "rendering", "print", "convert", "converter", "export",
                               "html2pdf", "pdfgen", "template", "templates", "invoice", "invoices", "report",
                               "reports", "email", "emails", "preview"})
OAUTH_WORDS = frozenset({"authorize", "authorization", "oauth", "oauth2", "callback", "token", "saml", "saml2",
                         "sso", "acs", "openid", "oidc", "auth", "login"})
OAUTH_KEYS = frozenset({"responsetype", "clientid", "redirecturi", "state", "codechallenge",
                        "codechallengemethod", "nonce", "samlrequest", "samlresponse", "relaystate", "granttype",
                        "scope"})
_TOKEN_SPLIT = re.compile(r"[^A-Za-z0-9]+")
_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_TAG = re.compile(r"<\s*[A-Za-z][A-Za-z0-9-]{0,20}[\s/>]")
_CD_NAME = re.compile(r'(?i)\bname="([^"]*)"')
_CD_FILE = re.compile(r'(?i)\bfilename\*?="?([^";\r\n]*)"?')
_PART_TYPE = re.compile(r"(?im)^content-type:[ \t]*([^\r\n;]+)")
_BOUNDARY = re.compile(r'(?i)boundary="?([^";\s]+)"?')
_GQL_KIND = re.compile(r"^\s*(query|mutation|subscription)\b")
MAX_UPLOAD_FACTS = 20


def words(text: str) -> set[str]:
    """`/api/v1/bulkImport/{id}` -> {api, v1, bulk, import, bulkimport, id}."""
    out: set[str] = set()
    for chunk in _TOKEN_SPLIT.split(text or ""):
        if not chunk:
            continue
        out.add(chunk.lower())
        out.update(w.lower() for w in _CAMEL.sub(r"\1 \2", chunk).split())
    return out


# --- facts --------------------------------------------------------------------------------------

def _ctype_bucket(ctype: str) -> str:
    c = ctype.lower()
    for key, bucket in (("svg", "svg"), ("xml", "xml"), ("html", "html"), ("zip", "archive"),
                        ("x-tar", "archive"), ("gzip", "archive"), ("officedocument", "office"),
                        ("opendocument", "office"), ("pdf", "pdf"), ("image/", "image"), ("json", "json"),
                        ("text/", "text"), ("octet-stream", "binary")):
        if key in c:
            return bucket
    return "other" if c else "none"


def _ext(filename: str) -> str:
    name = filename.strip().strip('"').rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    if "." not in name:
        return "none"
    ext = name.rsplit(".", 1)[-1].lower()
    return ext if ext in KNOWN_EXTENSIONS else "other"


def _upload_facts(ex: CapturedExchange) -> list[dict[str, Any]]:
    mime, body = (ex.request_mime or "").lower(), ex.request_body or ""
    if "multipart/form-data" not in mime or not body:
        return []
    m = _BOUNDARY.search(ex.request_mime or "")
    if m is None:
        return []
    out: dict[str, dict[str, Any]] = {}
    for part in body.split("--" + m.group(1))[1:]:
        head = part.split("\r\n\r\n", 1)[0] if "\r\n\r\n" in part else part.split("\n\n", 1)[0]
        f = _CD_FILE.search(head)
        if f is None:
            continue
        n = _CD_NAME.search(head)
        field = safe_key(n.group(1))[: R.MAX_NAME] if n else "?"
        t = _PART_TYPE.search(head)
        out.setdefault(field or "?", {"field": field or "?", "ext": _ext(f.group(1)),
                                      "ctype": _ctype_bucket(t.group(1) if t else "")})
        if len(out) >= MAX_UPLOAD_FACTS:
            break
    return [out[k] for k in sorted(out)]


def _file_kind(value: str) -> str | None:
    v = value.strip()
    if not v or len(v) > 1024:
        return None
    if ".." in v or "%2e%2e" in v.lower():
        return "traversal"
    if "/" in v or "\\" in v:
        return "path"
    if re.fullmatch(r"[\w .-]{1,200}\.[A-Za-z0-9]{1,8}", v):
        return "filename"
    return None


def _file_param_facts(values: list[tuple[str, str, str]], sensitive: Any) -> list[dict[str, Any]]:
    wanted = {R.norm_name(x) for x in FILE_PARAM_NAMES}
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for loc, name, value in values:
        if R.norm_name(name) not in wanted or sensitive(name):
            continue
        kind = _file_kind(value)
        if kind is None or value.lower().startswith(("http://", "https://", "//")):
            continue
        key = (loc, safe_key(name)[: R.MAX_NAME])
        prev = out.get(key)
        if prev is None or (kind == "traversal" and prev["kind"] != "traversal"):
            out[key] = {"loc": loc, "name": key[1], "kind": kind}
    return [out[k] for k in sorted(out)][: R.MAX_PARAM_FACTS]


def _xml_facts(ex: CapturedExchange) -> dict[str, Any]:
    out: dict[str, Any] = {}
    body = (ex.request_body or "")[: R.MAX_BODY_SCAN]
    mime = (ex.request_mime or "").lower()
    head = body.lstrip()[:512].lower()
    if body:
        if "soap" in mime or "<soap" in head or ":envelope" in head:
            out["body"] = "soap"
        elif "svg" in mime or head.startswith("<svg") or ("<svg" in head and head.startswith("<?xml")):
            out["body"] = "svg"
        elif "xml" in mime or head.startswith("<?xml") or (head.startswith("<") and not head.startswith("<!doctype html")
                                                          and "x-www-form" not in mime and "json" not in mime
                                                          and "html" not in mime and "multipart" not in mime
                                                          and re.match(r"<[a-z_][\w:.-]*[\s>]", head) is not None):
            out["body"] = "xml"
        if out and "<!doctype" in body[:4096].lower():
            out["doctype"] = True
        if out and "<!entity" in body[:8192].lower():
            out["entity"] = True
    try:
        query = urlsplit(ex.url).query
    except ValueError:
        query = ""
    resp = (ex.response_body or "")[:4096].lower()
    if any(k.lower() in ("wsdl", "singlewsdl") for k, _ in parse_qsl(query, keep_blank_values=True)) \
            or query.lower() in ("wsdl", "singlewsdl") or "<wsdl:definitions" in resp or "<definitions" in resp \
            and "schemas.xmlsoap.org/wsdl" in resp:
        out["wsdl"] = True
    return out


def _bucket_response_type(value: str) -> str:
    parts = set(value.lower().replace("+", " ").split())
    if not parts:
        return "none"
    if "code" in parts and parts & {"token", "id_token"}:
        return "hybrid"
    if "code" in parts:
        return "code"
    if parts & {"token", "id_token"}:
        return "implicit"
    return "other"


def _redirect_scheme(value: str) -> str:
    v = value.strip().lower()
    if v.startswith("https://"):
        return "https"
    if v.startswith("http://"):
        return "http"
    if v.startswith("//"):
        return "scheme_relative"
    if v.startswith("/"):
        return "relative"
    if re.match(r"^[a-z][a-z0-9+.-]{1,30}:", v):
        return "custom"
    return "other"


_GRANTS = ("authorization_code", "client_credentials", "password", "refresh_token", "implicit",
           "urn:ietf:params:oauth:grant-type:device_code", "urn:ietf:params:oauth:grant-type:jwt-bearer")


def _oauth_facts(values: list[tuple[str, str, str]]) -> dict[str, Any]:
    by = {}
    for _loc, name, value in values:
        by.setdefault(R.norm_name(name), value)
    if not (OAUTH_KEYS & set(by)):
        return {}
    out: dict[str, Any] = {}
    if "responsetype" in by:
        out["response_type"] = _bucket_response_type(by["responsetype"])
    if "redirecturi" in by:
        out["redirect_scheme"] = _redirect_scheme(by["redirecturi"])
    if "granttype" in by:
        g = by["granttype"].strip().lower()
        out["grant_type"] = g if g in _GRANTS else "other"
    if "samlrequest" in by:
        out["saml"] = "request"
    elif "samlresponse" in by:
        out["saml"] = "response"
    for flag, key in (("has_state", "state"), ("has_pkce", "codechallenge"), ("has_nonce", "nonce"),
                      ("has_client_id", "clientid")):
        out[flag] = key in by
    return out


def _graphql_facts(ex: CapturedExchange) -> dict[str, Any]:
    if ex.method.upper() not in ("POST", "GET") or not ex.request_body and "query=" not in ex.url:
        return {}
    query: str | None = None
    if ex.request_body:
        try:
            data = json.loads(ex.request_body)
        except (ValueError, RecursionError):
            data = None
        if isinstance(data, dict) and isinstance(data.get("query"), str):
            query = data["query"]
    if query is None and ex.method.upper() == "GET" and "/graphql" in ex.path.lower():
        try:
            query = dict(parse_qsl(urlsplit(ex.url).query)).get("query")
        except ValueError:
            query = None
    if not query:
        return {}
    m = _GQL_KIND.match(query)
    out: dict[str, Any] = {"op_type": m.group(1) if m else ("query" if query.lstrip().startswith("{") else "other")}
    if "__schema" in query or "__type" in query:
        out["introspection_query"] = True
    resp = ex.response_body or ""
    if resp[:1] in ("{", "["):
        if '"__schema"' in resp[: R.MAX_BODY_SCAN]:
            out["introspection_response"] = True
        if '"errors"' in resp[: R.MAX_BODY_SCAN]:
            out["errors"] = True
        if "did you mean" in resp[: R.MAX_BODY_SCAN].lower():
            out["suggestions"] = True
    return out


def _url_param_facts(ex: CapturedExchange, values: list[tuple[str, str, str]], sensitive: Any
                     ) -> list[dict[str, Any]]:
    from trafficdiff.passive.facts import host_relation, value_kind
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for loc, name, value in values:
        if R.is_redirect_name(name) or R.is_fetch_name(name) or sensitive(name):
            continue  # v1.2 `params` already covers these names
        kind, host = value_kind(value)
        if kind not in ("abs_url", "scheme_rel"):
            continue
        key = (loc, safe_key(name)[: R.MAX_NAME] or "?")
        out.setdefault(key, {"loc": loc, "name": key[1], "kind": kind, "rel": host_relation(host, ex.host)})
    return [out[k] for k in sorted(out)][: R.MAX_PARAM_FACTS]


def _html_param_facts(values: list[tuple[str, str, str]], sensitive: Any) -> list[dict[str, str]]:
    out: dict[tuple[str, str], dict[str, str]] = {}
    for loc, name, value in values:
        if sensitive(name) or not _TAG.search(value[:4096]):
            continue
        key = (loc, safe_key(name)[: R.MAX_NAME] or "?")
        out.setdefault(key, {"loc": loc, "name": key[1]})
    return [out[k] for k in sorted(out)][: R.MAX_PARAM_FACTS]


def surface_facts(ex: CapturedExchange, values: list[tuple[str, str, str]], sensitive: Any) -> dict[str, Any]:
    facts: dict[str, Any] = {
        "uploads": _upload_facts(ex),
        "file_params": _file_param_facts(values, sensitive),
        "xml": _xml_facts(ex),
        "oauth": _oauth_facts(values),
        "graphql": _graphql_facts(ex),
        "url_params": _url_param_facts(ex, values, sensitive),
        "html_params": _html_param_facts(values, sensitive),
    }
    return {k: v for k, v in facts.items() if v}


# --- detectors ------------------------------------------------------------------------------------

def _route_words(row: Any) -> set[str]:
    w = words(row.path or "")
    if row.graphql_operation:
        w |= words(row.graphql_operation)
    return w


def detect(row: Any, s: Any, endpoint: Any, Hit: Any) -> Iterable[Any]:
    """All surface hits of one stored capture (`endpoint(row)` -> (method, ep); `Hit` from the engine)."""
    method, ep = endpoint(row)
    f = row.passive_facts if getattr(row, "facts_version", 0) >= 2 else {}
    w = _route_words(row)
    write = row.method.upper() in WRITE_METHODS
    role = row.role_label
    yield from _uploads(row, f, w, write, method, ep, role, Hit)
    yield from _xml(row, f, write, method, ep, role, Hit)
    yield from _oauth(row, f, w, method, ep, role, Hit)
    yield from _graphql(row, f, s, method, ep, role, Hit)
    yield from _renderer(row, f, w, write, method, ep, role, Hit)


def _uploads(row: Any, f: dict, w: set[str], write: bool, method: str, ep: str, role: str, Hit: Any
             ) -> Iterable[Any]:
    T = R.UPLOAD_SINK
    for u in f.get("uploads", []):
        risky = u["ext"] in RISKY_EXTENSIONS or u["ctype"] in ("svg", "xml", "html", "archive", "office")
        conf = "high" if risky else "medium"
        detail = (f"multipart file upload in field `{u['field']}` (extension {u['ext']}, content type "
                  f"{u['ctype']})")
        yield Hit(T, method, ep, f"upload:{u['field']}", conf, detail, role, row.id,
                  (("ext", u["ext"]), ("ctype", u["ctype"])))
    for p in f.get("file_params", []):
        conf = {"traversal": "high", "path": "medium", "filename": "medium"}[p["kind"]]
        detail = f"{p['loc']} parameter `{p['name']}` carries a {p['kind']}-like value (file / path sink)"
        yield Hit(T, method, ep, f"{p['loc']}:{p['name']}", conf, detail, role, row.id,
                  (("location", p["loc"]), ("value_kind", p["kind"])))
    if f.get("uploads") or not 200 <= row.status_code < 400:
        return
    hit_up, hit_ex = sorted(w & UPLOAD_WORDS), sorted(w & EXPORT_WORDS)
    if write and (hit_up or hit_ex):
        word = (hit_up or hit_ex)[0]
        yield Hit(T, method, ep, f"route:{word}", "medium",
                  f"{row.method.upper()} on an import / export / upload route (`{word}`)", role, row.id,
                  (("route_word", word),))
    elif hit_ex or hit_up:
        word = (hit_ex or hit_up)[0]
        yield Hit(T, method, ep, f"route:{word}", "low", f"import / export / file route (`{word}`)", role,
                  row.id, (("route_word", word),))


def _xml(row: Any, f: dict, write: bool, method: str, ep: str, role: str, Hit: Any) -> Iterable[Any]:
    T = R.XXE_SURFACE
    x = f.get("xml", {})
    body = x.get("body")
    if body:
        conf = "high" if (write or x.get("doctype") or x.get("entity") or body in ("soap", "svg")) else "medium"
        extra = [k for k in ("doctype", "entity") if x.get(k)]
        detail = f"request body is {body.upper()}" + (f" ({', '.join(extra)} present)" if extra else "") + \
            f" on {row.method.upper()}"
        yield Hit(T, method, ep, f"request_body:{body}", conf, detail, role, row.id,
                  (("body", body), *(("marker", e) for e in extra)))
    for u in f.get("uploads", []):
        if u["ext"] == "svg" or u["ctype"] == "svg" or u["ext"] in ("xml", "xsl", "xslt", "dtd") \
                or u["ctype"] == "xml":
            kind = "svg" if "svg" in (u["ext"], u["ctype"]) else "xml"
            yield Hit(T, method, ep, f"upload:{kind}", "high", f"{kind.upper()} file upload in field `{u['field']}`",
                      role, row.id, (("upload", kind),))
    if x.get("wsdl"):
        yield Hit(T, method, ep, "wsdl", "medium", "WSDL / SOAP service description exposed", role, row.id,
                  (("marker", "wsdl"),))
    mime = (row.response_mime or "").lower()
    if not body and "xml" in mime and "svg" not in mime and 200 <= row.status_code < 300 \
            and "html" not in mime and "rss" not in mime and "atom" not in mime:
        yield Hit(T, method, ep, "response_xml", "low", "endpoint answers with XML (parser on the server side)",
                  role, row.id, (("marker", "response_xml"),))


def _oauth(row: Any, f: dict, w: set[str], method: str, ep: str, role: str, Hit: Any) -> Iterable[Any]:
    T = R.OAUTH_SURFACE
    o = dict(f.get("oauth", {}))
    keys = {R.norm_name(k) for k in row.query_keys}
    if not o and keys & OAUTH_KEYS:  # captures imported before v1.3: query key names are stored
        o = {"has_state": "state" in keys, "has_pkce": "codechallenge" in keys, "has_client_id": "clientid" in keys,
             "keys_only": True}
        if "responsetype" in keys:
            o["response_type"] = "unknown"
        if "samlrequest" in keys:
            o["saml"] = "request"
        elif "samlresponse" in keys:
            o["saml"] = "response"
    route_hit = bool(w & {"authorize", "authorization", "oauth", "oauth2", "saml", "saml2", "sso", "acs",
                          "openid", "oidc"})
    if not o and not route_hit:
        return
    issued: list[tuple[str, str, str]] = []
    authorize = "response_type" in o and o.get("has_client_id")
    if authorize and not o.get("has_state"):
        issued.append(("missing_state", "high", "authorization request without `state` (login CSRF)"))
    if o.get("redirect_scheme") == "http":
        issued.append(("redirect_uri_http", "high", "`redirect_uri` uses plain http"))
    elif o.get("redirect_scheme") in ("scheme_relative", "relative", "other"):
        issued.append(("redirect_uri_loose", "medium", f"`redirect_uri` is {o['redirect_scheme'].replace('_', '-')}"))
    for p in f.get("params", []):
        if R.norm_name(p["name"]) == "redirecturi" and p.get("echo") != "none" and p.get("rel") in (
                "cross_site", "public_ip"):
            issued.append(("redirect_uri_echo_cross_site", "medium",
                           "3xx Location echoes a cross-site `redirect_uri`"))
            break
    if o.get("response_type") in ("implicit", "hybrid"):
        issued.append(("implicit_flow", "medium", f"{o['response_type']} flow (token in the front channel)"))
    if o.get("response_type") == "code" and not o.get("has_pkce"):
        issued.append(("no_pkce", "low", "authorization code request without PKCE"))
    if o.get("saml"):
        issued.append(("saml_endpoint", "medium", f"SAML {o['saml']} endpoint (signature / XML handling surface)"))
    if not issued:
        issued.append(("oauth_endpoint", "low", "OAuth / OIDC / SSO endpoint"))
    for name, conf, detail in issued:
        yield Hit(T, method, ep, name, conf, detail, role, row.id, (("issue", name),))


def _graphql(row: Any, f: dict, s: Any, method: str, ep: str, role: str, Hit: Any) -> Iterable[Any]:
    T = R.GRAPHQL_SURFACE
    g = f.get("graphql", {})
    body = row.response_body or ""
    gql_like = bool(g) or row.graphql_operation is not None or "graphql" in (row.path or "").lower()
    if not gql_like:
        return
    ok = 200 <= row.status_code < 300
    if ok and (g.get("introspection_response") or (body[:1] == "{" and '"__schema"' in body[: R.MAX_BODY_SCAN])):
        yield Hit(T, "*", ep, "introspection_enabled", "high", "GraphQL introspection answered (`__schema`)", role,
                  row.id, (("issue", "introspection_enabled"),))
    if g.get("suggestions") or (body[:1] == "{" and "did you mean" in body[: R.MAX_BODY_SCAN].lower()
                                and '"errors"' in body[: R.MAX_BODY_SCAN]):
        yield Hit(T, "*", ep, "field_suggestions", "medium", "GraphQL error messages suggest field names",
                  role, row.id, (("issue", "field_suggestions"),))
    if g.get("op_type") == "mutation":
        unauth = role_is_unauth(role, getattr(s, "unauth_roles", frozenset()))
        if unauth and ok and not g.get("errors"):
            yield Hit(T, method, ep, "unauthenticated_mutation", "high",
                      f"mutation `{row.graphql_operation or '<anonymous>'}` answered 2xx without errors for an "
                      "unauthenticated role", role, row.id, (("issue", "unauthenticated_mutation"),))
        else:
            yield Hit(T, "*", ep, "mutations_exposed", "low", "GraphQL endpoint accepts mutations", role, row.id,
                      (("issue", "mutations_exposed"),))


def role_is_unauth(role: str, unauth: frozenset[str]) -> bool:
    return R.norm_name(role) in unauth


def _renderer(row: Any, f: dict, w: set[str], write: bool, method: str, ep: str, role: str, Hit: Any
              ) -> Iterable[Any]:
    T = R.RENDERER_SINK
    sink = sorted(w & RENDER_WORDS)
    if not sink:
        return
    word = sink[0]
    # URL parameters with redirect / fetch names are already `ssrf_candidate` / `open_redirect_candidate`
    # findings (v1.2); the renderer sink adds the ones those names miss, so one parameter is reported once
    covered = bool(f.get("params"))
    url_params = f.get("url_params", [])
    html_params = f.get("html_params", [])
    if url_params:
        for p in url_params:
            conf = "high" if write and p["loc"] in ("json", "form") else "medium"
            detail = (f"`{word}` endpoint takes a URL in {p['loc']} parameter `{p['name']}` ({p.get('rel', '?')})")
            yield Hit(T, method, ep, f"{p['loc']}:{p['name']}", conf, detail, role, row.id,
                      (("route_word", word), ("location", p["loc"]), ("value_kind", p["kind"])))
    if html_params and w & HTML_RENDER_WORDS:
        hw = sorted(w & HTML_RENDER_WORDS)[0]
        for p in html_params:
            detail = f"`{hw}` endpoint takes HTML in {p['loc']} parameter `{p['name']}` (server-side render / SSTI)"
            yield Hit(T, method, ep, f"{p['loc']}:{p['name']}", "medium", detail, role, row.id,
                      (("route_word", hw), ("location", p["loc"]), ("value_kind", "html")))
    if not url_params and not html_params and not covered and 200 <= row.status_code < 400:
        yield Hit(T, method, ep, f"route:{word}", "low", f"renderer / fetcher route (`{word}`)", role, row.id,
                  (("route_word", word),))
