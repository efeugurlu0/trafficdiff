"""Structural JWT metadata, extracted in memory BEFORE Phase A redaction (zero raw token storage).

Only non-secret structure is kept per token: where it was seen (a location such
as `request_header:authorization`, never a value), the header `alg`, whether a
`kid` is present (boolean only), and the payload claim *key names*. Claim
values, signatures and the token itself are never kept, logged or rendered;
anything that fails to decode is simply skipped (no error text either).
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any

from trafficdiff.importer import CapturedExchange
from trafficdiff.redactor import JWT_RE
from trafficdiff.signals import safe_key

MAX_TOKENS = 10            # per exchange
MAX_CLAIMS = 50            # per token
MAX_SEGMENT = 16 * 1024    # chars of base64url per decoded segment
_ALG_RE = re.compile(r"^[A-Za-z0-9+_-]{1,20}$")


def _segment_json(segment: str) -> Any:
    if len(segment) > MAX_SEGMENT:
        return None
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        return json.loads(raw.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError, RecursionError):
        return None


def token_metadata(token: str, location: str) -> dict[str, Any] | None:
    """{location, alg, kid_present, claim_keys} for one compact JWT, or None if undecodable."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header = _segment_json(parts[0])
    if not isinstance(header, dict):
        return None
    alg = header.get("alg")
    payload = _segment_json(parts[1])
    claims = sorted({safe_key(str(k)) for k in payload})[:MAX_CLAIMS] if isinstance(payload, dict) else None
    return {
        "location": location,
        "alg": alg if isinstance(alg, str) and _ALG_RE.match(alg) else "unknown",
        "kid_present": "kid" in header,
        "claim_keys": claims,
    }


def _scan(text: str | None, location: str, out: dict[str, dict[str, Any]]) -> None:
    if not text or len(out) >= MAX_TOKENS:
        return
    for m in JWT_RE.finditer(text):
        meta = token_metadata(m.group(0), location)
        if meta is not None:
            out.setdefault(json.dumps(meta, sort_keys=True), meta)
        if len(out) >= MAX_TOKENS:
            return


def extract_jwt_metadata(ex: CapturedExchange) -> tuple[dict[str, Any], ...]:
    """Structural metadata of every JWT in a raw (not yet redacted) exchange; deduplicated, sorted."""
    found: dict[str, dict[str, Any]] = {}
    for name, value in ex.request_headers:
        _scan(value, f"request_header:{name.lower()[:64]}", found)
    _scan(ex.url, "request_url", found)
    _scan(ex.request_body, "request_body", found)
    for name, value in ex.response_headers:
        _scan(value, f"response_header:{name.lower()[:64]}", found)
    _scan(ex.response_body, "response_body", found)
    return tuple(found[k] for k in sorted(found))
