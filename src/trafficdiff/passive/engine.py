"""Passive signal engine (v1.2): detectors over stored captures -> deduplicated `ps_` findings.

Zero requests are sent. Detectors read two things:

- the value-free facts extracted before redaction (`captures.passive_facts`, only for
  captures imported with v1.2+: `facts_version >= 1`), and
- what was always stored: redacted headers (CORS, CSP), stored JSON key structure and
  request key paths (mass assignment), JWT structure (`alg: none`).

Findings are computed at read time (never stored), so a detector change needs no
data migration. Each finding has a stable ID over its evidence identity:
`ps_` + 16 hex of SHA-256 over (version, type, method, endpoint, name). Review
state and notes live in `finding_reviews`.

Noise control: two-factor rules (a suspicious name alone never fires), content-type
gating, confidence tiers (`low` hidden by default), dedup on
(type, endpoint, parameter/header name), a per-type cap, and Review Priority capped
at R2 (high) / R3 (medium, low) so authorization evidence (R0/R1) stays on top.

Nothing here is a vulnerability verdict: every finding is a candidate for manual review.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from trafficdiff.importer import CapturedExchange
from trafficdiff.inventory import endpoint_key
from trafficdiff.observations import _cors_check, _header
from trafficdiff.passive import rules as R
from trafficdiff.passive import js_leads, surface
from trafficdiff.passive.facts import csp_fact
from trafficdiff.priority import R2, R3
from trafficdiff.signals import WRITE_METHODS, leaf_name, mass_assignment_candidates, resource_family

ID_PREFIX = "ps_"
_MATERIAL_VERSION = "trafficdiff/passive-finding/v1"
HOST_LEVEL = "*"
DEFAULT_MAX_PER_TYPE = 50

NOTE = ("Passive candidates from captured traffic (zero requests sent). Pointers for manual review on "
        "authorized programs, not vulnerability verdicts.")

VERIFY_HINTS: dict[str, str] = {
    R.OPEN_REDIRECT: "Check by hand whether the parameter accepts an external URL and where the browser lands.",
    R.SSRF: "Check by hand (out-of-band, authorized only) whether the server fetches the URL it is given.",
    R.XSS_REFLECTION: "Check by hand whether the reflected input can break out of its HTML / script context.",
    R.WEAK_CSP: "Review whether the policy still blocks injected inline script on this host.",
    R.CORS_MISCONFIG: "Check by hand which Origins are reflected with credentials (one manual request).",
    R.SESSION_COOKIE: "Review whether this cookie carries the session and why the flag is missing.",
    R.JWT_WEAKNESS: "Review how the server validates this token (algorithm, key source, expiry).",
    R.DATA_EXPOSURE: "Open the stored response and judge whether the exposed detail is sensitive.",
    R.MASS_ASSIGNMENT: "Check by hand whether a write accepts this field from this role.",
    R.UPLOAD_SINK: "Review by hand how the server stores, parses and serves this file / path (authorized only).",
    R.XXE_SURFACE: "Check by hand whether the XML parser resolves DTDs / external entities (benign, authorized only).",
    R.OAUTH_SURFACE: "Walk the login flow by hand: state binding, redirect_uri matching, PKCE and token delivery.",
    R.GRAPHQL_SURFACE: "Review the schema and resolver authorization by hand with each captured role.",
    R.RENDERER_SINK: "Check by hand (out-of-band, authorized only) what the renderer fetches or evaluates.",
    R.JS_HIDDEN_ENDPOINT: "Request the path by hand with each captured role and compare (authorized only).",
    R.JS_SECRET: "Open the script and judge whether the key is live and privileged; rotate-and-report if so.",
    R.JS_GRAPHQL_OPERATION: "Check by hand whether each role can call this operation (authorized only).",
    R.JS_FEATURE_FLAG: "Review what the flag unlocks and whether the server enforces it too.",
}


@dataclass(frozen=True)
class PassiveSettings:
    trusted_origins: frozenset[str] = frozenset()
    ignore_params: frozenset[str] = frozenset()   # normalized names
    jwt_max_lifetime: int = R.DEFAULT_JWT_MAX_LIFETIME
    privilege_fields: tuple[str, ...] = R.PRIVILEGE_FIELDS
    max_per_type: int = DEFAULT_MAX_PER_TYPE
    unauth_roles: frozenset[str] = frozenset()     # normalized role labels meaning "no credentials" (v1.3)
    js_ignore_paths: tuple[str, ...] = ()          # hidden-endpoint paths never reported (glob / re:)


@dataclass(frozen=True)
class Hit:
    ftype: str
    method: str
    endpoint: str
    name: str
    confidence: str
    detail: str
    role: str
    capture_id: int | None
    evidence: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class PassiveFinding:
    finding_id: str
    finding_type: str
    category: str
    confidence: str
    method: str
    endpoint: str
    name: str
    detail: str
    roles: tuple[str, ...]
    occurrence_count: int
    capture_ids: tuple[int, ...]
    evidence: dict[str, list[str]] = field(default_factory=dict)

    @property
    def review_priority(self) -> str:
        return R2 if self.confidence == "high" else R3

    @property
    def verify_hint(self) -> str:
        return VERIFY_HINTS[self.finding_type]

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id, "finding_type": self.finding_type, "category": self.category,
            "confidence": self.confidence, "review_priority": self.review_priority, "method": self.method,
            "endpoint": self.endpoint, "name": self.name, "detail": self.detail, "roles": list(self.roles),
            "occurrences": self.occurrence_count, "evidence": self.evidence,
        }


def passive_finding_id(ftype: str, method: str, endpoint: str, name: str) -> str:
    material = json.dumps([_MATERIAL_VERSION, ftype, method, endpoint, name], separators=(",", ":"),
                          ensure_ascii=False)
    return ID_PREFIX + hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


# --- helpers ----------------------------------------------------------------------------------

def _exchange(row: Any) -> CapturedExchange:
    return CapturedExchange(
        method=row.method, url=row.url, host=row.host, path=row.path, query_keys=row.query_keys,
        status_code=row.status_code, request_headers=row.request_headers,
        response_headers=row.response_headers, response_mime=row.response_mime,
        response_body=row.response_body, graphql_operation=row.graphql_operation,
        request_key_paths=row.request_key_paths, jwt_metadata=row.jwt_metadata,
    )


def _endpoint(row: Any) -> tuple[str, str]:
    k = endpoint_key(row)
    return k.method, f"{k.host}{k.path_template}"


def _host(row: Any) -> str:
    return (row.host or "?").lower()


def _max_conf(a: str, b: str) -> str:
    return a if R.CONFIDENCE_RANK[a] <= R.CONFIDENCE_RANK[b] else b


def _down(conf: str) -> str:
    return {"high": "medium", "medium": "low"}.get(conf, "low")


_KIND_TEXT = {"abs_url": "an absolute URL", "scheme_rel": "a scheme-relative URL", "rel_path": "a relative path",
              "host": "a host name", "ip": "an IP literal"}


# --- detectors (one row) ------------------------------------------------------------------------

def _params(row: Any, s: PassiveSettings) -> Iterable[Hit]:
    method, ep = _endpoint(row)
    mime = (row.response_mime or "").lower()
    page_like = 300 <= row.status_code < 400 or "html" in mime
    for p in row.passive_facts.get("params", []):
        if R.norm_name(p["name"]) in s.ignore_params:
            continue
        kind, rel, echo, loc = p["kind"], p["rel"], p["echo"], p["loc"]
        redirect, fetch = bool(p.get("redirect")), bool(p.get("fetch"))
        if redirect and fetch:  # e.g. `url`: a page / 3xx answer reads as redirect, an API answer as fetch
            redirect, fetch = (True, False) if (page_like or echo != "none") else (False, True)
        ev = (("location", loc), ("value_kind", kind), ("host_relation", rel), ("location_echo", echo))
        name = f"{loc}:{p['name']}"
        if redirect and kind in ("abs_url", "scheme_rel", "rel_path", "host"):
            if echo != "none" and rel in ("cross_site", "public_ip"):
                conf = "high"
            elif echo != "none" or (kind in ("abs_url", "scheme_rel") and rel == "cross_site"):
                conf = "medium"
            else:
                conf = "low"
            detail = (f"{loc} parameter `{p['name']}` carries {_KIND_TEXT[kind]} ({rel})"
                      + (f"; the 3xx Location echoes it ({echo})" if echo != "none" else ""))
            yield Hit(R.OPEN_REDIRECT, method, ep, name, conf, detail, row.role_label, row.id, ev)
        if fetch and kind in ("abs_url", "scheme_rel", "host", "ip"):
            if rel in ("private_ip", "metadata_ip", "loopback_ip"):
                conf = "high"
            elif loc in ("json", "form") and row.method.upper() in WRITE_METHODS:
                conf = "high"
            elif "html" not in mime:
                conf = "medium"
            else:
                conf = "low"
            detail = f"{loc} parameter `{p['name']}` carries {_KIND_TEXT[kind]} ({rel})"
            yield Hit(R.SSRF, method, ep, name, conf, detail, row.role_label, row.id, ev)


def _csp_state(row: Any) -> dict[str, Any] | None:
    return csp_fact(_exchange(row))


def _reflections(row: Any, s: PassiveSettings) -> Iterable[Hit]:
    refl = row.passive_facts.get("reflections", [])
    if not refl:
        return
    method, ep = _endpoint(row)
    csp = _csp_state(row)
    csp_text = "n/a" if csp is None else csp["state"] + (f" ({', '.join(csp['issues'])})" if csp["issues"] else "")
    for r in refl:
        if R.norm_name(r["name"]) in s.ignore_params:
            continue
        ctx, chars = r["ctx"], r["chars"]
        angle, quote = "angle" in chars, "quote" in chars
        if angle and ctx in ("html_text", "attr", "script"):
            conf = "high"
        elif quote and ctx in ("attr", "script"):
            conf = "high"
        elif (angle or quote) and ctx == "js":
            conf = "medium"
        elif chars == "plain" and ctx in ("script", "js"):
            conf = "medium"
        else:
            conf = "low"
        detail = (f"{r['loc']} parameter `{r['name']}` reflected unescaped in {ctx} context "
                  f"(characters: {chars}); CSP: {csp_text}")
        ev = (("location", r["loc"]), ("context", ctx), ("characters", chars), ("csp", csp_text))
        yield Hit(R.XSS_REFLECTION, method, ep, f"{r['loc']}:{r['name']}", conf, detail, row.role_label, row.id, ev)


def _weak_csp(row: Any) -> Iterable[Hit]:
    if not 200 <= row.status_code < 300:
        return
    csp = _csp_state(row)
    if csp is None or csp["state"] != "permissive":
        return
    detail = "Content-Security-Policy present but permissive: " + ", ".join(csp["issues"])
    yield Hit(R.WEAK_CSP, HOST_LEVEL, _host(row), "content-security-policy", "medium", detail, row.role_label,
              row.id, tuple(("issue", i) for i in csp["issues"]))


_CORS_CONF = {"cors_reflected_origin_with_credentials": "high", "cors_null_origin_with_credentials": "high",
              "cors_wildcard_with_credentials": "medium"}
_CORS_TEXT = {"cors_reflected_origin_with_credentials": "cross-site Origin reflected in ACAO with credentials",
              "cors_null_origin_with_credentials": "ACAO `null` with credentials",
              "cors_wildcard_with_credentials": "ACAO `*` with credentials"}


def _cors(row: Any, s: PassiveSettings) -> Iterable[Hit]:
    ex = _exchange(row)
    check = _cors_check(ex)  # same code path as the v0.3 passive observations
    if check is None:
        return
    origin = (_header(ex.request_headers, "origin") or "").lower().rstrip("/")
    if origin and origin in s.trusted_origins:
        return
    method, ep = _endpoint(row)
    yield Hit(R.CORS_MISCONFIG, method, ep, "access-control-allow-origin", _CORS_CONF[check], _CORS_TEXT[check],
              row.role_label, row.id, (("check", check),))


def _cookies(row: Any) -> Iterable[Hit]:
    for c in row.passive_facts.get("cookies", []):
        issues = []
        if not c["httponly"]:
            issues.append("missing_httponly")
        if c["https"] and not c["secure"]:
            issues.append("missing_secure")
        if c["samesite"] == "absent":
            issues.append("missing_samesite")
        if c["samesite"] == "none" and not c["secure"]:
            issues.append("samesite_none_without_secure")
        if not issues:
            continue
        strong = {"missing_httponly", "missing_secure", "samesite_none_without_secure"} & set(issues)
        conf = "high" if strong and c["basis"] == "name" else "low"
        detail = f"session-like cookie `{c['name']}` ({c['basis']} match): " + ", ".join(issues)
        yield Hit(R.SESSION_COOKIE, HOST_LEVEL, _host(row), f"cookie:{c['name']}", conf, detail, row.role_label,
                  row.id, tuple(("issue", i) for i in issues))


def _jwt(row: Any, s: PassiveSettings) -> Iterable[Hit]:
    per_loc: dict[str, set[str]] = defaultdict(set)
    for meta in row.jwt_metadata:  # stored since v0.3: works on databases imported before v1.2
        if str(meta.get("alg", "")).lower() == "none":
            per_loc[str(meta.get("location", "?"))].add("alg_none")
    for j in row.passive_facts.get("jwt", []):
        loc, alg = str(j["loc"]), str(j["alg"])
        if alg.lower() == "none":
            per_loc[loc].add("alg_none")
        if alg.upper().startswith("HS") and j["key_hints"]:
            per_loc[loc].add("hmac_with_key_header")
        if {"jku", "x5u"} & set(j["key_hints"]):
            per_loc[loc].add("key_url_header")
        if j["kid_shape"] in ("url", "path"):
            per_loc[loc].add(f"kid_{j['kid_shape']}")
        if not j["exp"]:
            per_loc[loc].add("missing_exp")
        elif j["lifetime"] is not None and j["lifetime"] > s.jwt_max_lifetime:
            per_loc[loc].add("long_lifetime")
    for loc, issues in sorted(per_loc.items()):
        conf = "high" if issues & {"alg_none", "hmac_with_key_header"} else "medium"
        detail = f"JWT at {loc}: " + ", ".join(sorted(issues))
        yield Hit(R.JWT_WEAKNESS, HOST_LEVEL, _host(row), f"jwt:{loc}", conf, detail, row.role_label, row.id,
                  tuple(("issue", i) for i in sorted(issues)))


_PATTERN_CONF = {pid: conf for pid, conf, _ in R.EXPOSURE_PATTERNS}


def _exposure(row: Any) -> Iterable[Hit]:
    facts = row.passive_facts.get("exposure", [])
    if not facts:
        return
    method, ep = _endpoint(row)
    mime = (row.response_mime or "").lower()
    benign_page = 200 <= row.status_code < 300 and "html" in mime  # docs / blog pages quoting traces
    for f in facts:
        pid = f["pattern"]
        if pid.startswith("sensitive_key:"):
            conf, name = "high", f"{pid}@{f.get('path', '$')}"
            detail = f"response key `{f.get('path', '$')}` ({pid.split(':', 1)[1]}) holds a non-empty value"
        else:
            conf = "high" if pid == "internal_ip:metadata" else _PATTERN_CONF.get(pid, "medium")
            name, detail = pid, f"response contains {pid.replace(':', ' / ')} (HTTP {row.status_code})"
        if benign_page and not pid.startswith("sensitive_key:"):
            conf = _down(conf)
        yield Hit(R.DATA_EXPOSURE, method, ep, name, conf, detail, row.role_label, row.id, (("pattern", pid),))


def _mass_assignment(rows: Sequence[Any], s: PassiveSettings) -> Iterable[Hit]:
    wanted = {R.norm_name(f) for f in s.privilege_fields}
    by_family: dict[str, list[Any]] = defaultdict(list)
    for row in rows:
        fam = resource_family(row)
        if fam is not None:
            by_family[fam].append(row)
    seen: set[tuple[str, str]] = set()
    for c in mass_assignment_candidates(rows, s.privilege_fields):
        leaf = leaf_name(c.field_path)
        if (c.family, leaf) in seen:
            continue
        seen.add((c.family, leaf))
        conf = "high" if c.sent_in_write else "medium"
        detail = (f"privilege / ownership field `{leaf}` returned by GET in a family that accepts writes"
                  + ("; a captured write body already sends it" if c.sent_in_write else ""))
        for row in by_family[c.family]:
            yield Hit(R.MASS_ASSIGNMENT, HOST_LEVEL, c.family, f"field:{leaf}", conf, detail, row.role_label,
                      row.id, (("field", leaf), ("sent_in_write", str(c.sent_in_write).lower())))
    for fam, items in sorted(by_family.items()):
        for row in items:
            if row.method.upper() not in WRITE_METHODS:
                continue
            for path in row.request_key_paths:
                leaf = leaf_name(path)
                if leaf not in wanted or (fam, leaf) in seen:
                    continue
                detail = f"a captured write body sends privilege / ownership field `{leaf}`"
                yield Hit(R.MASS_ASSIGNMENT, HOST_LEVEL, fam, f"field:{leaf}", "high", detail, row.role_label,
                          row.id, (("field", leaf), ("sent_in_write", "true")))


# --- engine -----------------------------------------------------------------------------------

def hits(rows: Sequence[Any], s: PassiveSettings, scripts: Sequence[Any] = ()) -> list[Hit]:
    out: list[Hit] = list(js_leads.hits(rows, scripts, s, Hit))  # v1.3 script_facts
    for row in rows:
        if getattr(row, "origin", "capture") != "capture":
            continue
        out += _cors(row, s)
        out += _weak_csp(row)
        out += _jwt(row, s)
        if getattr(row, "facts_version", 0) >= 1:
            out += _params(row, s)
            out += _reflections(row, s)
            out += _cookies(row)
            out += _exposure(row)
        out += surface.detect(row, s, _endpoint, Hit)  # v1.3 (fact-based parts need facts_version >= 2)
    out += _mass_assignment([r for r in rows if getattr(r, "origin", "capture") == "capture"], s)
    return out


def aggregate(items: Iterable[Hit]) -> list[PassiveFinding]:
    groups: dict[tuple[str, str, str, str], list[Hit]] = defaultdict(list)
    for h in items:
        groups[(h.ftype, h.method, h.endpoint, h.name)].append(h)
    out = []
    for (ftype, method, ep, name), hs in groups.items():
        conf = "low"
        for h in hs:
            conf = _max_conf(conf, h.confidence)
        best = sorted((h for h in hs if h.confidence == conf), key=lambda h: (h.detail, h.capture_id or 0))[0]
        evidence: dict[str, set[str]] = defaultdict(set)
        for h in hs:
            for k, v in h.evidence:
                evidence[k].add(v)
        ids = sorted({h.capture_id for h in hs if h.capture_id is not None})
        out.append(PassiveFinding(
            finding_id=passive_finding_id(ftype, method, ep, name), finding_type=ftype,
            category=R.CATEGORY_OF[ftype], confidence=conf, method=method, endpoint=ep, name=name,
            detail=best.detail, roles=tuple(sorted({h.role for h in hs})),
            occurrence_count=len(ids) or len(hs), capture_ids=tuple(ids[:5]),
            evidence={k: sorted(v)[:10] for k, v in sorted(evidence.items())},
        ))
    return out


def _order(f: PassiveFinding) -> tuple[int, int, int, str]:
    return (R.CONFIDENCE_RANK[f.confidence], R.PASSIVE_TYPES.index(f.finding_type), -f.occurrence_count,
            f.finding_id)


@dataclass(frozen=True)
class PassiveResult:
    findings: tuple[PassiveFinding, ...]
    omitted_by_type: dict[str, int]
    captures_without_facts: int


def passive_findings(rows: Sequence[Any], settings: PassiveSettings | None = None,
                     scripts: Sequence[Any] = ()) -> PassiveResult:
    """Deduplicated passive findings for stored (non-replay) captures and mined scripts, capped per type."""
    s = settings or PassiveSettings()
    found = sorted(aggregate(hits(rows, s, scripts)), key=_order)
    kept: list[PassiveFinding] = []
    per_type: dict[str, int] = defaultdict(int)
    omitted: dict[str, int] = defaultdict(int)
    for f in found:
        if per_type[f.finding_type] >= s.max_per_type:
            omitted[f.finding_type] += 1
            continue
        per_type[f.finding_type] += 1
        kept.append(f)
    without = sum(1 for r in rows if getattr(r, "origin", "capture") == "capture"
                  and getattr(r, "facts_version", 0) < 1)
    return PassiveResult(tuple(kept), dict(sorted(omitted.items())), without)
