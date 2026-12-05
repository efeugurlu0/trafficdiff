"""Passive security observations (`passive_security_observation`): never vulnerability verdicts.

Three analyzers read already captured, Phase A-redacted traffic (zero requests sent):

CORS
  - `cors_wildcard_with_credentials`: `Access-Control-Allow-Origin: *` together with
    `Access-Control-Allow-Credentials: true`.
  - `cors_null_origin_with_credentials`: ACAO `null` with credentials.
  - `cors_reflected_origin_with_credentials`: the request `Origin` (a different
    site) is echoed in ACAO with credentials.
  - `cors_divergence_across_contexts`: the CORS header profile of one endpoint
    differs between auth contexts.
Cache
  - `cache_public_on_authenticated_response`: an authenticated 2xx JSON response
    declares `Cache-Control: public`.
  - `cache_missing_private_no_store`: an authenticated 2xx JSON response has
    neither `no-store` nor `private`.
  A response is authenticated when its auth context is not an unauthenticated
  label and the request carried a credential header (name only; values are redacted).
JWT structure (metadata extracted before redaction; see `jwtmeta.py`)
  - `jwt_alg_none`: a token header declares `alg: none`.
  - `jwt_claim_set_divergence`: claim key names differ between auth contexts.
  - `jwt_header_divergence`: `alg` or `kid` presence differs between auth contexts.

Every item is a pointer for manual review with a deterministic Review Priority.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from trafficdiff.importer import CapturedExchange
from trafficdiff.inventory import endpoint_key
from trafficdiff.priority import R2, R3, ReviewPriority, is_unauthenticated, rank

SIGNAL = "passive_security_observation"
NOTE = (
    "passive_security_observation: header and token structure seen in captured traffic. "
    "Pointers for manual review, not vulnerability verdicts."
)
CREDENTIAL_HEADERS = frozenset({"authorization", "cookie", "x-api-key", "proxy-authorization", "x-auth-token"})

CHECK_PRIORITY: dict[str, ReviewPriority] = {
    "cors_wildcard_with_credentials": R2,
    "cors_null_origin_with_credentials": R2,
    "cors_reflected_origin_with_credentials": R2,
    "cors_divergence_across_contexts": R3,
    "cache_public_on_authenticated_response": R2,
    "cache_missing_private_no_store": R3,
    "jwt_alg_none": R2,
    "jwt_claim_set_divergence": R3,
    "jwt_header_divergence": R3,
}
CHECKS = tuple(CHECK_PRIORITY)
DETAILS = {
    "cors_wildcard_with_credentials": "ACAO `*` with Access-Control-Allow-Credentials: true.",
    "cors_null_origin_with_credentials": "ACAO `null` with Access-Control-Allow-Credentials: true.",
    "cors_reflected_origin_with_credentials": (
        "Cross-site request Origin echoed in ACAO with credentials; check whether arbitrary origins are reflected."),
    "cache_public_on_authenticated_response": "Authenticated 2xx JSON response declares Cache-Control: public.",
    "cache_missing_private_no_store": "Authenticated 2xx JSON response without Cache-Control no-store or private.",
    "jwt_alg_none": "A JWT header declares alg `none`.",
}


@dataclass(frozen=True, slots=True)
class PassiveObservation:
    check: str
    endpoint: str
    contexts: tuple[str, ...]
    detail: str

    @property
    def review_priority(self) -> ReviewPriority:
        return CHECK_PRIORITY[self.check]

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal": SIGNAL,
            "check": self.check,
            "endpoint": self.endpoint,
            "auth_contexts": list(self.contexts),
            "detail": self.detail,
            "review_priority": self.review_priority,
        }


def _label(ex: CapturedExchange) -> str:
    k = endpoint_key(ex)
    q = f"?{','.join(k.query_keys)}" if k.query_keys else ""
    return f"{k.method} {k.host}{k.path_template}{q}"


def _header(headers: Iterable[tuple[str, str]], name: str) -> str | None:
    for n, v in headers:
        if n.lower() == name:
            return v.strip()
    return None


def _ok(status: int) -> bool:
    return 200 <= status < 300


# Lightweight built-in heuristic, NOT a full Public Suffix List: common two-label
# public suffixes, so `attacker.co.uk` and `victim.co.uk` are different sites.
TWO_LABEL_PUBLIC_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk",
    "com.tr", "org.tr", "gov.tr", "edu.tr", "net.tr", "gen.tr", "biz.tr", "info.tr",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "co.in", "net.in", "org.in", "gov.in", "ac.in",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
    "co.za", "org.za", "gov.za", "ac.za",
    "com.cn", "com.mx", "com.ar", "co.kr", "com.sg", "com.hk", "co.il", "com.pl",
})


def registrable_domain(host: str) -> str:
    """Approximate registrable domain ("eTLD+1"): last two labels, or three under a known two-label suffix."""
    labels = [x for x in host.lower().rstrip(".").split(".") if x]
    n = 3 if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LABEL_PUBLIC_SUFFIXES else 2
    return ".".join(labels[-n:])


def _same_site(origin: str, host: str) -> bool:
    try:
        o = (urlsplit(origin).hostname or "").lower()
    except ValueError:
        return False
    return bool(o) and registrable_domain(o) == registrable_domain(host)


def cors_profile(ex: CapturedExchange) -> str:
    """Value-free CORS profile: ACAO category + credentials flag (e.g. `reflected+credentials`)."""
    acao = _header(ex.response_headers, "access-control-allow-origin")
    creds = (_header(ex.response_headers, "access-control-allow-credentials") or "").lower() == "true"
    origin = _header(ex.request_headers, "origin")
    if acao is None:
        kind = "absent"
    elif acao == "*":
        kind = "wildcard"
    elif acao.lower() == "null":
        kind = "null"
    elif origin and acao == origin:
        kind = "reflected"
    else:
        kind = "fixed"
    return f"{kind}+credentials" if creds else kind


def _cors_check(ex: CapturedExchange) -> str | None:
    profile = cors_profile(ex)
    if profile == "wildcard+credentials":
        return "cors_wildcard_with_credentials"
    if profile == "null+credentials":
        return "cors_null_origin_with_credentials"
    if profile == "reflected+credentials" and not _same_site(_header(ex.request_headers, "origin") or "", ex.host):
        return "cors_reflected_origin_with_credentials"
    return None


def is_authenticated(ex: CapturedExchange, context: str, unauth_roles: Iterable[str],
                     credential_headers: Iterable[str] = CREDENTIAL_HEADERS) -> bool:
    if is_unauthenticated(context, unauth_roles):
        return False
    names = {h.lower() for h in credential_headers}
    return any(n.lower() in names for n, _ in ex.request_headers)


def _cache_check(ex: CapturedExchange) -> str | None:
    if not _ok(ex.status_code) or "json" not in ex.response_mime.lower():
        return None
    cc = (_header(ex.response_headers, "cache-control") or "").lower()
    directives = {d.strip().split("=", 1)[0] for d in cc.split(",") if d.strip()}
    if "public" in directives:
        return "cache_public_on_authenticated_response"
    if not directives & {"no-store", "private"}:
        return "cache_missing_private_no_store"
    return None


class _Collector:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str, str], set[str]] = defaultdict(set)

    def add(self, check: str, endpoint: str, context: str, detail: str | None = None) -> None:
        self.items[(check, endpoint, detail or DETAILS[check])].add(context)

    def result(self) -> list[PassiveObservation]:
        return [PassiveObservation(c, e, tuple(sorted(ctx)), d) for (c, e, d), ctx in self.items.items()]


def _jwt_divergence(contexts: Mapping[str, Sequence[CapturedExchange]], out: _Collector) -> None:
    # per location: context -> claim key union / header shapes (alg, kid present)
    claims: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    headers: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for ctx, items in contexts.items():
        for ex in items:
            for meta in ex.jwt_metadata:
                loc = str(meta.get("location", "?"))
                if meta.get("claim_keys") is not None:
                    claims[loc][ctx].update(str(k) for k in meta["claim_keys"])
                headers[loc][ctx].add(f"alg={meta.get('alg')},kid={'yes' if meta.get('kid_present') else 'no'}")
    for loc, per_ctx in sorted(claims.items()):
        if len(per_ctx) < 2:
            continue
        common = set.intersection(*per_ctx.values())
        extra = {ctx: sorted(keys - common) for ctx, keys in per_ctx.items() if keys - common}
        if extra:
            detail = f"JWT claim key names at {loc} differ; only in: " + "; ".join(
                f"{ctx}: {', '.join(keys[:8])}" for ctx, keys in sorted(extra.items()))
            for ctx in per_ctx:
                out.add("jwt_claim_set_divergence", loc, ctx, detail)
    for loc, per_ctx in sorted(headers.items()):
        if len(per_ctx) >= 2 and len({frozenset(v) for v in per_ctx.values()}) > 1:
            detail = f"JWT header shape at {loc} differs: " + "; ".join(
                f"{ctx}: {' / '.join(sorted(v))}" for ctx, v in sorted(per_ctx.items()))
            for ctx in per_ctx:
                out.add("jwt_header_divergence", loc, ctx, detail)


def passive_observations(
    contexts: Mapping[str, Sequence[CapturedExchange]],
    unauth_roles: Iterable[str] = (),
    credential_headers: Iterable[str] = CREDENTIAL_HEADERS,
) -> list[PassiveObservation]:
    """All passive security observations for the given auth contexts, sorted by Review Priority."""
    unauth = tuple(unauth_roles)
    out = _Collector()
    profiles: dict[str, dict[str, str]] = defaultdict(dict)  # endpoint -> context -> first CORS profile
    for ctx, items in contexts.items():
        for ex in items:
            label = _label(ex)
            check = _cors_check(ex)
            if check:
                out.add(check, label, ctx)
            profiles[label].setdefault(ctx, cors_profile(ex))
            if is_authenticated(ex, ctx, unauth, credential_headers):
                cache = _cache_check(ex)
                if cache:
                    out.add(cache, label, ctx)
            for meta in ex.jwt_metadata:
                if str(meta.get("alg", "")).lower() == "none":
                    out.add("jwt_alg_none", str(meta.get("location", "?")), ctx)
    for label, per_ctx in profiles.items():
        if len(per_ctx) >= 2 and len(set(per_ctx.values())) > 1:
            detail = "CORS profile differs: " + "; ".join(f"{c}: {p}" for c, p in sorted(per_ctx.items()))
            for ctx in per_ctx:
                out.add("cors_divergence_across_contexts", label, ctx, detail)
    _jwt_divergence(contexts, out)
    return sorted(out.result(), key=lambda o: (rank(o.review_priority), CHECKS.index(o.check), o.endpoint, o.detail))
