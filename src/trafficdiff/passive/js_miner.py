"""Passive JS bundle miner (v1.3): value-free facts from same-origin scripts, in memory.

Input is a script body (or the inline script blocks of an HTML page) that is already
in memory: an imported JS response, or a script the capture guard fetched for the
browser. Nothing is requested. The body is read once, before Phase A redaction, and
dropped; only these facts are kept (`script_facts`, schema v7):

- `endpoints`: API-shaped paths referenced as string literals, templated with
  `capture.routes.template` (`{id}` for numeric / UUID / hex / `@` / 4+ digit /
  opaque segments, `${...}` and `:param`), query dropped; absolute URLs only when
  their host is in scope (third-party SDK URLs are ignored).
- `secrets`: secret *pattern IDs* with a count (`aws_access_key_id`, ...). Never the
  value, a prefix, a length, an offset or surrounding text.
- `graphql`: operation names (`[A-Za-z_][A-Za-z0-9_]{0,63}`) and their type.
- `flags`: feature-flag names read through known SDK call shapes.

False-positive control: string literals only, an API-prefix allowlist, static-file /
regex / bare-prefix rejection, placeholder and entropy checks for secrets, and a
fail-closed value check on every stored string (email, JWT, UUID, long hex, long
digit runs, high-entropy tokens): a string that still looks like a value is dropped.

Caps are deterministic (no wall clock): scripts over `max_bytes` are skipped and
counted, at most `MAX_LITERALS` candidate literals are read per script, and every
fact list has its own cap. All regexes are linear (no nested quantifiers).
"""

from __future__ import annotations

import base64
import binascii
import fnmatch
import json
import math
import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from trafficdiff.capture.routes import normalize_route, template
from trafficdiff.identity import ID_PLACEHOLDER
from trafficdiff.redactor import EMAIL_RE, JWT_RE
from trafficdiff.signals import is_high_entropy_token

JS_FACTS_VERSION = 1
DEFAULT_MAX_BYTES = 2 * 1024 * 1024
MAX_LITERALS = 20_000
MAX_ENDPOINTS = 200
MAX_GRAPHQL = 100
MAX_FLAGS = 50
MAX_SECRETS = 20
MAX_INLINE_CHARS = 512 * 1024
MAX_PATH_LEN = 200
MAX_SEGMENTS = 12
INLINE_SUFFIX = "#inline"

JS_MIMES = ("javascript", "ecmascript")
SCRIPT_EXTENSIONS = (".js", ".mjs", ".cjs")

# --- endpoints ------------------------------------------------------------------------------------

API_PREFIXES = frozenset({
    "api", "apis", "rest", "rpc", "graphql", "gql", "internal", "admin", "private", "debug", "actuator",
    "manage", "management", "_api", "_internal", "_admin", "backend", "svc", "service", "services",
})
GENERIC_PREFIXES = frozenset({"api", "apis", "rest", "rpc", "_api", "backend", "svc", "service", "services"})
_VERSION_SEG = re.compile(r"^v\d{1,2}(?:\.\d{1,2})?$", re.I)
SINGLE_SEGMENT_OK = frozenset({"graphql", "gql", "admin", "internal", "debug", "actuator"})
STATIC_EXTENSIONS = (
    ".js", ".mjs", ".cjs", ".map", ".css", ".scss", ".less", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".avif", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm", ".mp3", ".wav",
    ".ogg", ".html", ".htm", ".json", ".txt", ".md", ".wasm", ".pdf", ".xml", ".ts", ".tsx", ".jsx", ".vue",
)
_QUOTED_PATH = re.compile(
    r"""(["'`])((?:https?://[A-Za-z0-9.-]{1,253}(?::\d{1,5})?)?/(?:[A-Za-z0-9_\-.~%@+:,;=!/{}]|\$\{[^}\n]{0,60}\})"""
    r"""{1,250}(?:\?[^"'`\s]{0,200})?)\1""")
_TEMPLATE_EXPR = re.compile(r"\$\{[^}\n]{0,60}\}")
_EXPRESS_PARAM = re.compile(r"^:[A-Za-z_]\w{0,40}\??$")
_BRACE_PARAM = re.compile(r"^\{[A-Za-z_]\w{0,40}\}$")
_SEG_OK = re.compile(r"^[A-Za-z0-9_\-.~]{1,64}$")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_LONG_HEX = re.compile(r"[0-9a-f]{16,}", re.I)
_LONG_DIGITS = re.compile(r"\d{6,}")

# --- secrets (pattern id, confidence, regex); value group 1 is what the checks look at --------------

SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("aws_access_key_id", "high", re.compile(r"(?<![A-Z0-9])((?:AKIA|ASIA)[A-Z0-9]{16})(?![A-Z0-9])")),
    ("stripe_secret_key", "high", re.compile(r"(?<![A-Za-z0-9])((?:sk|rk)_live_[A-Za-z0-9]{20,99})(?![A-Za-z0-9])")),
    ("github_token", "high", re.compile(
        r"(?<![A-Za-z0-9_])(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})(?![A-Za-z0-9_])")),
    ("private_key_block", "high", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:\\n|\\r|\s){1,4}"
        r"([A-Za-z0-9+/=]{40})")),
    ("slack_token", "high", re.compile(r"(?<![A-Za-z0-9])(xox[abprs]-[A-Za-z0-9-]{10,200})(?![A-Za-z0-9-])")),
    ("slack_webhook", "high", re.compile(
        r"hooks\.slack\.com/services/(T[A-Z0-9]{6,12}/B[A-Z0-9]{6,12}/[A-Za-z0-9]{20,40})")),
    ("sendgrid_key", "high", re.compile(r"(?<![A-Za-z0-9])(SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{30,64})")),
    ("google_api_key", "low", re.compile(r"(?<![A-Za-z0-9_-])(AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])")),
    ("hardcoded_bearer", "medium", re.compile(r"""["'`]Bearer\s{1,3}([A-Za-z0-9._~+/=-]{20,2048})["'`]""")),
    ("hardcoded_basic", "medium", re.compile(r"""["'`]Basic\s{1,3}([A-Za-z0-9+/]{12,400}={0,2})["'`]""")),
    ("jwt_literal", "medium", re.compile(
        r"""["'`](eyJ[A-Za-z0-9_-]{8,2048}\.eyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{0,2048})["'`]""")),
)
SECRET_CONFIDENCE = {pid: conf for pid, conf, _ in SECRET_PATTERNS}
# display labels (no auth-scheme word followed by a space: outputs pass the Phase A text check unchanged)
SECRET_LABELS = {
    "aws_access_key_id": "AWS access key ID", "stripe_secret_key": "Stripe live secret key",
    "github_token": "GitHub token", "private_key_block": "PEM private key", "slack_token": "Slack token",
    "slack_webhook": "Slack webhook URL", "sendgrid_key": "SendGrid API key", "google_api_key": "Google API key",
    "hardcoded_bearer": "hard-coded Bearer-scheme token", "hardcoded_basic": "hard-coded Basic-auth credential",
    "jwt_literal": "hard-coded JWT",
}
_PLACEHOLDER_WORDS = ("example", "xxxx", "your", "sample", "dummy", "placeholder", "changeme", "redacted",
                      "fake", "test", "0000000", "1234567")
_REPEAT = re.compile(r"(.)\1{5,}")

# --- GraphQL ----------------------------------------------------------------------------------------

_GQL_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_GQL_DOC = re.compile(r"\b(query|mutation|subscription)[ \t\r\n]{1,8}([A-Za-z_][A-Za-z0-9_]{0,63})[ \t\r\n]{0,8}[({@]")
_GQL_AST = re.compile(
    r"""operation\s{0,4}:\s{0,4}["'](query|mutation|subscription)["']\s{0,4},\s{0,4}name\s{0,4}:\s{0,4}\{\s{0,4}"""
    r"""kind\s{0,4}:\s{0,4}["']Name["']\s{0,4},\s{0,4}value\s{0,4}:\s{0,4}["']([A-Za-z_][A-Za-z0-9_]{0,63})["']""")
_GQL_OPNAME = re.compile(r"""operationName["']?\s{0,4}:\s{0,4}["']([A-Za-z_][A-Za-z0-9_]{0,63})["']""")
_GQL_STOP = frozenset({"string", "params", "parameters", "selector", "result", "results", "builder", "string",
                       "the", "a", "an", "and", "is", "to", "of", "for", "with", "this", "that"})

# --- feature flags ------------------------------------------------------------------------------------

_FLAG_CALL = re.compile(
    r"""\b(?:isFeatureEnabled|isFeatureOn|isFlagEnabled|featureEnabled|isEnabled|useFlag|useFeatureFlag|"""
    r"""useFeature|useFeatureIsOn|getFeatureValue|getFeatureFlag|getFlag|boolVariation|variation|checkGate|"""
    r"""isOn)\(\s{0,4}["']([A-Za-z][A-Za-z0-9_.:-]{2,63})["']""")
_FLAG_PROP = re.compile(r"""\b(?:featureFlags|feature_flags|flags|features)\.([A-Za-z][A-Za-z0-9_]{2,63})\b""")
_FLAG_INDEX = re.compile(
    r"""\b(?:featureFlags|feature_flags|flags|features)\[\s{0,4}["']([A-Za-z][A-Za-z0-9_.:-]{2,63})["']\s{0,4}\]""")
_JS_MEMBERS = frozenset({
    "length", "map", "forEach", "filter", "push", "pop", "shift", "includes", "indexOf", "some", "every",
    "find", "findIndex", "join", "keys", "values", "entries", "has", "get", "set", "size", "toString",
    "concat", "slice", "splice", "reduce", "sort", "add", "delete", "clear", "then", "catch", "default",
    "prototype", "constructor", "call", "apply", "bind", "assign", "freeze", "enabled", "disabled", "value",
    "data", "list", "items", "all", "any", "current", "state", "props", "flag", "flags", "features",
    "global", "ignoreCase", "multiline", "sticky", "unicode", "dotAll", "hasIndices", "source", "name",
    "type", "id", "key", "options", "config", "length", "isArray",
})

_INLINE_SCRIPT = re.compile(r"<script\b([^>]{0,2000})>(.*?)</script\s*>", re.I | re.S)
_SCRIPT_SRC = re.compile(r"\bsrc\s*=", re.I)
_SCRIPT_TYPE = re.compile(r"""\btype\s*=\s*["']?([^"'\s>]+)""", re.I)
_JS_TYPES = frozenset({"text/javascript", "application/javascript", "module", "text/ecmascript",
                       "application/ecmascript", "text/jsx"})


# --- value checks -----------------------------------------------------------------------------------

def looks_like_value(text: str) -> bool:
    """True if a string we would store still carries something value-like (fail closed)."""
    if EMAIL_RE.search(text) or JWT_RE.search(text) or _UUID.search(text):
        return True
    if _LONG_HEX.search(text) or _LONG_DIGITS.search(text):
        return True
    return any(is_high_entropy_token(part) for part in re.split(r"[/?&=.:{}]", text) if part)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _placeholder(secret: str) -> bool:
    low = secret.lower()
    if any(w in low for w in _PLACEHOLDER_WORDS) or "<" in secret or "*" in secret:
        return True
    if _REPEAT.search(secret):
        return True
    return _entropy(secret) < 3.0


def _basic_ok(token: str) -> bool:
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    user, sep, pw = raw.partition(":")
    return bool(sep and user and pw and raw.isprintable())


def _jwt_ok(token: str) -> bool:
    head = token.split(".", 1)[0]
    try:
        data = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    return isinstance(data, dict) and "alg" in data


# --- settings -----------------------------------------------------------------------------------------

@dataclass(frozen=True)
class MinerSettings:
    enabled: bool = True
    max_bytes: int = DEFAULT_MAX_BYTES
    extra_prefixes: frozenset[str] = frozenset()
    in_scope: Callable[[str], bool] = field(default=lambda host: False)  # netloc -> in scope?

    def is_generic(self, seg: str) -> bool:
        low = seg.lower()
        return low in GENERIC_PREFIXES or low in self.extra_prefixes or bool(_VERSION_SEG.match(seg))

    def is_api_first(self, seg: str) -> bool:
        low = seg.lower()
        return low in API_PREFIXES or low in self.extra_prefixes or bool(_VERSION_SEG.match(seg))


# --- endpoints ----------------------------------------------------------------------------------------

def _segment(seg: str) -> str | None:
    if _EXPRESS_PARAM.match(seg) or _BRACE_PARAM.match(seg) or seg == ID_PLACEHOLDER:
        return ID_PLACEHOLDER
    if "${" in seg:
        return ID_PLACEHOLDER
    if not _SEG_OK.match(seg):
        return None
    return seg


def normalize_endpoint(raw: str, s: MinerSettings) -> tuple[str, str] | None:
    """(host or "", templated path) for an API-shaped literal, or None if it is rejected."""
    host = ""
    text = raw
    if text.lower().startswith(("http://", "https://")):
        try:
            parts = urlsplit(text)
            netloc = parts.netloc.lower()
        except ValueError:
            return None
        if not s.in_scope(netloc) or parts.username or parts.password:
            return None
        host, text = (parts.hostname or "").lower(), parts.path or "/"
    path = _TEMPLATE_EXPR.sub(ID_PLACEHOLDER, text.split("?", 1)[0].split("#", 1)[0])
    if len(path) > MAX_PATH_LEN or "//" in path or any(c in path for c in "^$\\()*|[] \t"):
        return None  # regex / glob / prose, not a route
    raw_segs = [x for x in path.rstrip("/").split("/") if x]
    if not raw_segs or len(raw_segs) > MAX_SEGMENTS:
        return None
    if raw_segs[-1].lower().endswith(STATIC_EXTENSIONS):
        return None
    segs: list[str] = []
    for seg in raw_segs:
        norm = _segment(seg)
        if norm is None:
            return None
        segs.append(norm)
    if not s.is_api_first(segs[0]):
        return None
    meaningful = [x for x in segs if x != ID_PLACEHOLDER and not s.is_generic(x)]
    if not meaningful or (len(segs) == 1 and segs[0].lower() not in SINGLE_SEGMENT_OK):
        return None  # a bare prefix such as /api or /api/v1, or a lone non-API word
    templated = template("/" + "/".join(segs))
    if looks_like_value(templated.replace(ID_PLACEHOLDER, "")):
        return None
    return host, templated


# --- mining ------------------------------------------------------------------------------------------

def _endpoints(text: str, s: MinerSettings, stats: dict[str, int]) -> list[dict[str, str]]:
    out: dict[tuple[str, str], dict[str, str]] = {}
    for n, m in enumerate(_QUOTED_PATH.finditer(text)):
        if n >= MAX_LITERALS:
            stats["literal_cap_hit"] = 1
            break
        got = normalize_endpoint(m.group(2), s)
        if got is None:
            continue
        host, path = got
        out.setdefault((host, path), {"host": host, "path": path} if host else {"path": path})
        if len(out) >= MAX_ENDPOINTS:
            break
    return [out[k] for k in sorted(out)]


def _secrets(text: str) -> list[dict[str, Any]]:
    counts: Counter[str] = Counter()
    for pid, _conf, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            value = m.group(1)
            if pid == "private_key_block":
                ok = _entropy(value) >= 3.5
            elif pid == "hardcoded_bearer":
                ok = not _placeholder(value) and (bool(JWT_RE.fullmatch(value)) or is_high_entropy_token(value[:128])
                                                  or _entropy(value) >= 3.5)
            elif pid == "hardcoded_basic":
                ok = not _placeholder(value) and _basic_ok(value)
            elif pid == "jwt_literal":
                ok = _jwt_ok(value)
            else:
                ok = not _placeholder(value)
            if ok:
                counts[pid] += 1
            if counts[pid] >= 1000:
                break
        if len(counts) >= MAX_SECRETS:
            break
    return [{"pattern": p, "count": min(c, 999)} for p, c in sorted(counts.items())]


def _graphql(text: str) -> list[dict[str, str]]:
    out: dict[str, str] = {}

    def add(name: str, kind: str) -> None:
        if not _GQL_NAME.match(name) or name.lower() in _GQL_STOP or looks_like_value(name):
            return
        if name in out and out[name] != "unknown":
            return
        if len(out) < MAX_GRAPHQL or name in out:
            out[name] = kind

    for m in _GQL_DOC.finditer(text):
        add(m.group(2), m.group(1))
    for m in _GQL_AST.finditer(text):
        add(m.group(2), m.group(1))
    for m in _GQL_OPNAME.finditer(text):
        add(m.group(1), "unknown")
    return [{"name": k, "type": out[k]} for k in sorted(out)]


def _flags(text: str) -> list[str]:
    out: set[str] = set()
    for rx in (_FLAG_CALL, _FLAG_PROP, _FLAG_INDEX):
        for m in rx.finditer(text):
            name = m.group(1)
            if name in _JS_MEMBERS or looks_like_value(name) or "@" in name:
                continue
            out.add(name)
            if len(out) >= MAX_FLAGS:
                return sorted(out)
    return sorted(out)


def mine_text(text: str, s: MinerSettings) -> dict[str, Any]:
    """Value-free facts of one script text (already size-checked by the caller)."""
    stats: dict[str, int] = {}
    facts: dict[str, Any] = {
        "endpoints": _endpoints(text, s, stats),
        "secrets": _secrets(text),
        "graphql": _graphql(text),
        "flags": _flags(text),
    }
    out = {k: v for k, v in facts.items() if v}
    if stats:
        out["capped"] = True
    return out


def inline_scripts(html: str) -> str:
    """Inline (no `src`) JavaScript blocks of an HTML page, joined; JSON / template blocks are skipped."""
    parts: list[str] = []
    total = 0
    for m in _INLINE_SCRIPT.finditer(html[:MAX_INLINE_CHARS * 4]):
        attrs, body = m.group(1), m.group(2)
        if _SCRIPT_SRC.search(attrs):
            continue
        t = _SCRIPT_TYPE.search(attrs)
        if t is not None and t.group(1).lower() not in _JS_TYPES:
            continue
        if not body.strip():
            continue
        parts.append(body)
        total += len(body)
        if total >= MAX_INLINE_CHARS:
            break
    return "\n;\n".join(parts)[:MAX_INLINE_CHARS]


def is_script(mime: str, path: str) -> bool:
    low_mime, low_path = (mime or "").lower(), (path or "").lower().split("?", 1)[0]
    if low_path.endswith(".map"):
        return False
    if any(m in low_mime for m in JS_MIMES):
        return True
    return low_path.endswith(SCRIPT_EXTENSIONS) and (not low_mime or "text/plain" in low_mime
                                                     or "octet-stream" in low_mime)


def is_html(mime: str) -> bool:
    low = (mime or "").lower()
    return "text/html" in low or "application/xhtml" in low


def _route_segment(seg: str) -> str:
    if not seg or seg == ID_PLACEHOLDER or not looks_like_value(seg):
        return seg
    seg = _LONG_DIGITS.sub("{n}", _LONG_HEX.sub("{hash}", seg))  # `main.3f9a...e1.js` -> `main.{hash}.js`
    return seg if not looks_like_value(seg.replace("{hash}", "").replace("{n}", "")) else ID_PLACEHOLDER


def script_route(url: str) -> str | None:
    """Templated script path (+ sorted query key names); content hashes become `{hash}`."""
    route = normalize_route(url)
    if route is None:
        return None
    path, sep, keys = route.split("#", 1)[0].partition("?")
    path = "/".join(_route_segment(x) for x in path.split("/"))
    safe_keys = ",".join(k for k in keys.split(",") if k and not looks_like_value(k)) if sep else ""
    return path + (f"?{safe_keys}" if safe_keys else "")


@dataclass(frozen=True)
class ScriptRecord:
    host: str
    route: str
    facts: dict[str, Any]


def mine_response(url: str, host: str, status: int, mime: str, body: str | bytes | None,
                  s: MinerSettings) -> ScriptRecord | None:
    """Facts of one in-memory response if it is a 2xx script or an HTML page with inline scripts.

    Never raises: anything unexpected yields None (no message, no value).
    """
    try:
        if not s.enabled or body is None or not 200 <= status < 300:
            return None
        path = urlsplit(url).path or "/"
        script, html = is_script(mime, path), is_html(mime)
        if not (script or html):
            return None
        size = len(body) if isinstance(body, bytes) else len(body.encode("utf-8", "ignore"))
        route = script_route(url)
        if route is None:
            return None
        if html:
            route = route.split("?", 1)[0] + INLINE_SUFFIX
        h = (host or "").lower().split(":", 1)[0]
        if script and size > s.max_bytes:
            return ScriptRecord(h, route, {"skipped": "oversize"})
        text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
        if html:
            text = inline_scripts(text[: s.max_bytes])
            if not text:
                return None
        facts = mine_text(text, s)
        if html and not facts:
            return None
        return ScriptRecord(h, route, facts)
    except Exception:  # noqa: BLE001 - never surface a value through an error
        return None


# --- merging ------------------------------------------------------------------------------------------

def merge_facts(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Union of two fact dicts for one script (re-import / re-capture / several roles)."""
    out: dict[str, Any] = {}
    eps = {(e.get("host", ""), e["path"]): e for e in [*old.get("endpoints", []), *new.get("endpoints", [])]}
    if eps:
        out["endpoints"] = [eps[k] for k in sorted(eps)][:MAX_ENDPOINTS]
    sec: Counter[str] = Counter()
    for e in [*old.get("secrets", []), *new.get("secrets", [])]:
        sec[e["pattern"]] = max(sec[e["pattern"]], int(e.get("count", 1)))
    if sec:
        out["secrets"] = [{"pattern": p, "count": c} for p, c in sorted(sec.items())][:MAX_SECRETS]
    gql: dict[str, str] = {}
    for e in [*old.get("graphql", []), *new.get("graphql", [])]:
        if gql.get(e["name"], "unknown") == "unknown":
            gql[e["name"]] = e["type"]
    if gql:
        out["graphql"] = [{"name": k, "type": gql[k]} for k in sorted(gql)][:MAX_GRAPHQL]
    flags = sorted({*old.get("flags", []), *new.get("flags", [])})
    if flags:
        out["flags"] = flags[:MAX_FLAGS]
    if old.get("capped") or new.get("capped"):
        out["capped"] = True
    if not out and (old.get("skipped") or new.get("skipped")):
        out["skipped"] = new.get("skipped") or old.get("skipped")
    return out


# --- capture-time collector ----------------------------------------------------------------------------

@dataclass
class ScriptCollector:
    """Facts of scripts the capture guard fetched, keyed by (host, route); bytes are never kept."""

    settings: MinerSettings
    records: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    mined: int = 0
    skipped_oversize: int = 0

    def add(self, url: str, status: int, mime: str, payload: bytes) -> None:
        if len(self.records) >= 2000:
            return
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            return
        rec = mine_response(url, host, status, mime or "application/javascript", payload, self.settings)
        if rec is None:
            return
        if rec.facts.get("skipped") == "oversize":
            self.skipped_oversize += 1
        else:
            self.mined += 1
        key = (rec.host, rec.route)
        self.records[key] = merge_facts(self.records.get(key, {}), rec.facts)

    def items(self) -> list[ScriptRecord]:
        return [ScriptRecord(h, r, f) for (h, r), f in sorted(self.records.items())]

    def stats(self) -> dict[str, int]:
        eps = {(e.get("host", h), e["path"]) for (h, _r), f in self.records.items() for e in f.get("endpoints", [])}
        ops = {g["name"] for f in self.records.values() for g in f.get("graphql", [])}
        return {"scripts_mined": self.mined, "skipped_oversize": self.skipped_oversize,
                "endpoint_refs": len(eps), "graphql_operations": len(ops)}


def ignored(path: str, patterns: Iterable[str]) -> bool:
    for p in patterns:
        if p.startswith("re:"):
            if re.search(p[3:], path):
                return True
        elif fnmatch.fnmatchcase(path, p):
            return True
    return False
