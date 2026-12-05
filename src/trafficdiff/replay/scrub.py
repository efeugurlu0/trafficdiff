"""Outbound secret scrubbing, auth swap and the fail-closed pre-send gate.

Nothing from the source capture's credentials reaches a replayed request:

- Request headers are rebuilt from an allowlist (`Accept`, `Accept-Language`,
  `X-Requested-With`, `Content-Type` for bodies, plus `replay.forward_headers`).
  Cookie, Authorization, API-key, CSRF, Origin, Referer and every other header
  are dropped. Then fixed headers (`User-Agent`, `Accept-Encoding: identity`,
  `replay.extra_headers`) and the target role's operator-supplied credentials
  are added. `unauth` roles get no credentials at all.
- Query, urlencoded-form and JSON keys that look secret (redaction rules plus
  `replay.secret_params`) are replaced by the target role's operator value for
  that exact key, or the request is refused. Query/body credentials only replace
  parameters the source request already carries (the request shape stays the
  same); header credentials are always set.
- Multipart, binary, unknown or malformed bodies are refused, as is a body on GET.
- Final gate: no source credential value (raw, URL-encoded, URL-decoded or
  base64) and no JWT / Bearer / Basic value may remain outside the injected
  credentials; any doubt or internal error refuses the request.

Refusals carry fixed reason codes, never values.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, quote_plus, unquote, unquote_plus, urlencode

from trafficdiff.config import CREDENTIAL_HEADER_NAMES, ReplayConfig
from trafficdiff.importer import CapturedExchange
from trafficdiff.redactor import AUTH_SCHEME_RE, JWT_RE, Redactor
from trafficdiff.replay.hostguard import DestinationRejected, Target, parse_target

DEFAULT_FORWARD_HEADERS = frozenset({"accept", "accept-language", "x-requested-with"})
SAFE_METHODS = frozenset({"GET"})
MUTATION_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
MIN_SECRET_LEN = 6
MAX_JSON_DEPTH = 32
CREDENTIAL_MASK = "[ROLE_CREDENTIAL]"
_COOKIE_SPLIT = re.compile(r"[;,]\s*")


class Refused(Exception):
    """A request that must not be sent. `code` is a fixed reason (never data)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class RoleCredentials:
    """Resolved operator credentials for the target role (in memory only)."""

    role: str
    headers: Mapping[str, str] = field(default_factory=dict)
    query: Mapping[str, str] = field(default_factory=dict)
    body: Mapping[str, str] = field(default_factory=dict)

    def values(self) -> list[str]:
        return [v for part in (self.headers, self.query, self.body) for v in part.values() if v]


@dataclass(frozen=True, slots=True)
class OutboundRequest:
    """A sanitized request ready for the transport. Holds injected credentials: never log or store it."""

    method: str
    target: Target
    query: str
    headers: tuple[tuple[str, str], ...]
    body: bytes | None
    injected_header_names: frozenset[str]
    injected_query_keys: frozenset[str]
    injected_values: tuple[str, ...]

    @property
    def request_target(self) -> str:
        return self.target.path + (f"?{self.query}" if self.query else "")

    def masked_url(self) -> str:
        """URL with injected query values masked (safe for display / Phase A)."""
        pairs = [(k, CREDENTIAL_MASK if k in self.injected_query_keys else v)
                 for k, v in parse_qsl(self.query, keep_blank_values=True)]
        return self.target.url(urlencode(pairs, quote_via=lambda v, *a: quote(v, safe="[]")) if pairs else "")

    def masked_headers(self) -> tuple[tuple[str, str], ...]:
        return tuple((n, CREDENTIAL_MASK if n.lower() in self.injected_header_names else v)
                     for n, v in self.headers)


@dataclass(frozen=True, slots=True)
class ScrubPolicy:
    replay: ReplayConfig
    redactor: Redactor
    allow_mutations: bool
    max_request_bytes: int

    def is_secret_key(self, key: str) -> bool:
        low = key.lower()
        return self.redactor.is_sensitive_key(key) or low in {p.lower() for p in self.replay.secret_params}


def _content_type(ex: CapturedExchange) -> str:
    mime = ex.request_mime or ""
    for n, v in ex.request_headers:
        if n.lower() == "content-type":
            mime = mime or v
    return mime.split(";", 1)[0].strip().lower()


_SECRETISH = ("auth", "token", "secret", "session", "cookie", "password", "apikey", "csrf", "xsrf", "credential")


def is_credential_header(name: str, policy: ScrubPolicy) -> bool:
    low = name.lower()
    squashed = re.sub(r"[^a-z0-9]", "", low)
    return (low in CREDENTIAL_HEADER_NAMES or policy.redactor.is_sensitive_header(name)
            or any(t in squashed for t in _SECRETISH))


# --- source secret collection -------------------------------------------------------------------

def secret_parts(name: str, value: str) -> list[str]:
    out = [value.strip()]
    low = name.lower()
    if low in ("cookie", "set-cookie"):
        for piece in _COOKIE_SPLIT.split(value):
            _, sep, v = piece.partition("=")
            if sep:
                out.append(v.strip().strip('"'))
    parts = value.split()
    if len(parts) >= 2:
        out.append(parts[-1])
        if parts[0].lower() == "basic":
            try:
                decoded = base64.b64decode(parts[-1], validate=True).decode("utf-8", "replace")
                out.append(decoded)
                out.extend(decoded.split(":", 1))
            except (ValueError, UnicodeError):
                pass
    return out


def _walk_secret_values(value: Any, policy: ScrubPolicy, depth: int, out: list[str]) -> None:
    if depth > MAX_JSON_DEPTH:
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if policy.is_secret_key(str(k)):
                _collect_scalars(v, out, depth + 1)
            _walk_secret_values(v, policy, depth + 1, out)
    elif isinstance(value, list):
        for item in value:
            _walk_secret_values(item, policy, depth + 1, out)


def _collect_scalars(value: Any, out: list[str], depth: int) -> None:
    if depth > MAX_JSON_DEPTH:
        return
    if isinstance(value, str | int | float) and not isinstance(value, bool):
        out.append(str(value))
    elif isinstance(value, dict):
        for v in value.values():
            _collect_scalars(v, out, depth + 1)
    elif isinstance(value, list):
        for v in value:
            _collect_scalars(v, out, depth + 1)


def source_secrets(ex: CapturedExchange, policy: ScrubPolicy) -> list[str]:
    """Every credential-like value in the source request (in memory only; used by the gate)."""
    out: list[str] = []
    for name, value in ex.request_headers:
        if is_credential_header(name, policy):
            out.extend(secret_parts(name, value))
    query = ex.url.split("?", 1)[1].split("#", 1)[0] if "?" in ex.url else ""
    for k, v in parse_qsl(query, keep_blank_values=True):
        if policy.is_secret_key(k):
            out.append(v)
    body = ex.request_body or ""
    if body:
        mime = _content_type(ex)
        if mime == "application/x-www-form-urlencoded":
            for k, v in parse_qsl(body, keep_blank_values=True):
                if policy.is_secret_key(k):
                    out.append(v)
        else:
            try:
                _walk_secret_values(json.loads(body), policy, 0, out)
            except (ValueError, RecursionError):
                pass
    for m in JWT_RE.finditer(" ".join([ex.url, body, *(v for _, v in ex.request_headers)])):
        out.append(m.group(0))
    return sorted({s for s in out if len(s) >= MIN_SECRET_LEN}, key=lambda s: (-len(s), s))


def secret_forms(secret: str) -> set[str]:
    forms = {secret, quote(secret, safe=""), quote_plus(secret, safe=""), unquote(secret), unquote_plus(secret)}
    raw = secret.encode()
    forms |= {base64.b64encode(raw).decode().rstrip("="), base64.urlsafe_b64encode(raw).decode().rstrip("=")}
    return {f for f in forms if len(f) >= MIN_SECRET_LEN}


# --- scrubbing ------------------------------------------------------------------------------------

def _scrub_pairs(pairs: list[tuple[str, str]], policy: ScrubPolicy, creds: Mapping[str, str],
                 what: str) -> tuple[list[tuple[str, str]], set[str]]:
    out: list[tuple[str, str]] = []
    injected: set[str] = set()
    for k, v in pairs:
        if k in creds:
            out.append((k, creds[k]))
            injected.add(k)
        elif policy.is_secret_key(k):
            raise Refused(f"unresolved_secret_{what}")
        else:
            out.append((k, v))
    return out, injected


def _scrub_json(value: Any, policy: ScrubPolicy, creds: Mapping[str, str], depth: int = 0) -> Any:
    if depth > MAX_JSON_DEPTH:
        raise Refused("body_too_deep")
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if k in creds:
                out[k] = creds[k]
            elif policy.is_secret_key(str(k)):
                raise Refused("unresolved_secret_body_key")
            else:
                out[k] = _scrub_json(v, policy, creds, depth + 1)
        return out
    if isinstance(value, list):
        return [_scrub_json(v, policy, creds, depth + 1) for v in value]
    return value


def _body(ex: CapturedExchange, method: str, policy: ScrubPolicy,
          creds: RoleCredentials) -> tuple[bytes | None, str | None]:
    body = ex.request_body
    if body is None or body == "":
        return None, None
    if method in SAFE_METHODS:
        raise Refused("body_on_safe_method")
    raw = body.encode("utf-8", "strict") if isinstance(body, str) else b""
    if len(raw) > policy.max_request_bytes:
        raise Refused("request_body_too_large")
    if "�" in body:
        raise Refused("body_not_utf8")
    mime = _content_type(ex)
    if mime.startswith("multipart/"):
        raise Refused("multipart_not_supported")
    if mime == "application/json" or (mime.startswith("application/") and mime.endswith("+json")):
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            raise Refused("body_malformed") from None
        clean = _scrub_json(data, policy, creds.body)
        out = json.dumps(clean, separators=(",", ":"), ensure_ascii=False).encode()
        ctype = "application/json"
    elif mime == "application/x-www-form-urlencoded":
        try:
            pairs = parse_qsl(body, keep_blank_values=True, strict_parsing=True)
        except ValueError:
            raise Refused("body_malformed") from None
        clean_pairs, _ = _scrub_pairs(pairs, policy, creds.body, "form_field")
        out = urlencode(clean_pairs).encode()
        ctype = "application/x-www-form-urlencoded"
    else:
        raise Refused("body_type_not_supported")
    if len(out) > policy.max_request_bytes:
        raise Refused("request_body_too_large")
    return out, ctype


def build_outbound(ex: CapturedExchange, policy: ScrubPolicy, creds: RoleCredentials) -> OutboundRequest:
    """Sanitize one source request for the target role, or raise `Refused` (fail closed)."""
    try:
        return _build(ex, policy, creds)
    except Refused:
        raise
    except DestinationRejected as exc:
        raise Refused(exc.code) from None
    except Exception:  # noqa: BLE001 - anything unexpected refuses the request
        raise Refused("scrub_failed") from None


def _build(ex: CapturedExchange, policy: ScrubPolicy, creds: RoleCredentials) -> OutboundRequest:
    method = ex.method.upper()
    if method in MUTATION_METHODS:
        if not policy.allow_mutations:
            raise Refused("method_requires_allow_mutations")
    elif method not in SAFE_METHODS:
        raise Refused("method_not_supported")
    rc = policy.replay
    target = parse_target(ex.url.split("#", 1)[0], rc.allowed_hosts, rc.allowed_ports, rc.allow_http)

    try:
        pairs = parse_qsl(target.query, keep_blank_values=True)
    except ValueError:
        raise Refused("query_malformed") from None
    clean_pairs, injected_q = _scrub_pairs(pairs, policy, creds.query, "query_param")
    query = urlencode(clean_pairs, quote_via=quote) if clean_pairs else ""

    body, ctype = _body(ex, method, policy, creds)

    forward = DEFAULT_FORWARD_HEADERS | {h.lower() for h in rc.forward_headers}
    headers: list[tuple[str, str]] = []
    for name, value in ex.request_headers:
        low = name.lower()
        if low in forward and not is_credential_header(name, policy):
            if any(c in value for c in "\r\n\x00"):
                raise Refused("header_malformed")
            headers.append((name, value))
    if ctype:
        headers.append(("Content-Type", ctype))
    headers.append(("User-Agent", rc.user_agent))
    headers.append(("Accept-Encoding", "identity"))
    headers.extend(rc.extra_headers.items())
    for name, value in creds.headers.items():
        headers = [(n, v) for n, v in headers if n.lower() != name.lower()]
        headers.append((name, value))
    for _, value in headers:
        if any(c in value for c in "\r\n\x00"):
            raise Refused("header_malformed")

    out = OutboundRequest(
        method=method, target=target, query=query, headers=tuple(headers), body=body,
        injected_header_names=frozenset(n.lower() for n in creds.headers),
        injected_query_keys=frozenset(injected_q),
        injected_values=tuple(creds.values()),
    )
    pre_send_gate(out, source_secrets(ex, policy))
    return out


def _strip_injected(text: str, injected: Iterable[str]) -> str:
    for value in sorted(injected, key=len, reverse=True):
        for form in {value, quote(value, safe=""), quote_plus(value, safe="")}:
            if form:
                text = text.replace(form, "")
    return text


def _outbound_texts(req: OutboundRequest) -> tuple[str, str]:
    """(header + query text, body text), each with injected credential values removed."""
    head = [req.request_target, unquote_plus(req.request_target)]
    for name, value in req.headers:
        if name.lower() not in req.injected_header_names:
            head.append(f"{name}: {value}")
    body: list[str] = []
    if req.body is not None:
        text = req.body.decode("utf-8", "replace")
        body.extend([text, unquote_plus(text)])
    return (_strip_injected("\n".join(head), req.injected_values),
            _strip_injected("\n".join(body), req.injected_values))


def pre_send_gate(req: OutboundRequest, secrets: Iterable[str]) -> None:
    """Last check before send: no source secret and no token-shaped value outside injected credentials."""
    head, body = _outbound_texts(req)
    text = head + "\n" + body
    injected = set(req.injected_values)
    for secret in secrets:
        if secret in injected:
            continue
        if any(form in text for form in secret_forms(secret)):
            raise Refused("source_secret_detected")
    if JWT_RE.search(text) or AUTH_SCHEME_RE.search(head):
        raise Refused("token_in_request")
    if req.body is not None and req.method in SAFE_METHODS:
        raise Refused("body_on_safe_method")


# --- display (dry-run report) -----------------------------------------------------------------------

def describe(req: OutboundRequest) -> dict[str, Any]:
    """Masked, value-free description: path template, query keys, header names, body key count."""
    from trafficdiff.identity import template_path

    keys = sorted({k for k, _ in parse_qsl(req.query, keep_blank_values=True)})
    return {
        "method": req.method,
        "host": req.target.host,
        "port": req.target.port,
        "path": template_path(req.target.path),
        "query_keys": keys,
        "header_names": sorted({n for n, _ in req.headers}, key=str.lower),
        "credentials": sorted(req.injected_header_names | req.injected_query_keys),
        "body_bytes": len(req.body) if req.body is not None else 0,
    }
