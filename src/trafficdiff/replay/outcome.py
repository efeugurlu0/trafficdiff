"""Neutral response observations and deterministic baseline comparison for replay results.

Labels describe what a response *looks like*; they never claim access, a bypass
or a vulnerability:

- `login_page`: redirect to a login/SSO route, or an HTML page with a password form
- `soft_404`: 2xx HTML/text that reads as "not found"
- `spa_fallback`: 2xx HTML app shell where the baseline was JSON (or a SPA root marker)
- `json_resource_response`: 2xx JSON object/array with content
- `generic_error_page`: 5xx, or an HTML error page
- `other`: none of the above

Baseline = the source capture's own response (the source role). The comparison
uses the boundary matrix terms (`same_status_review`, `access_diverged`,
`status_diverged`) plus a JSON key-structure comparison (`same`, `diverged`, `-`).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any

from trafficdiff.matrix import observe
from trafficdiff.priority import is_unauthenticated

OBSERVATIONS = ("login_page", "soft_404", "spa_fallback", "json_resource_response", "generic_error_page", "other")
NOTE = (
    "Replay observations describe responses neutrally and are pointers for manual review on explicitly "
    "authorized, in-scope programs, not vulnerability verdicts. GET requests can change state too."
)
_LOGIN_PATH = re.compile(r"(?i)/(log-?in|sign-?in|signon|sso|auth|oauth2?|session/new|account/login)(\b|/|\?|$)")
_PASSWORD_INPUT = re.compile(r"""(?i)<input[^>]+type\s*=\s*["']?password""")
_LOGIN_FORM = re.compile(r"""(?i)<form[^>]+action\s*=\s*["'][^"']*(log-?in|sign-?in|sso|auth)""")
_NOT_FOUND = re.compile(r"(?i)(\b404\b|not\s+found|page\s+(does\s+not|doesn't)\s+exist|no\s+longer\s+available)")
_SPA_SHELL = re.compile(
    r"""(?i)(<div\s+id\s*=\s*["'](root|app|__next|__nuxt)["']|<app-root|__NEXT_DATA__|"""
    r"""you\s+need\s+to\s+enable\s+javascript)""")
_ERROR_TITLE = re.compile(r"(?i)<title>[^<]*(error|exception|something went wrong|unavailable|forbidden)[^<]*</title>")
_TITLE = re.compile(r"(?i)<title>([^<]{0,200})</title>")
MAX_KEY_PATHS = 2000


def _header(headers: Iterable[tuple[str, str]], name: str) -> str:
    for n, v in headers:
        if n.lower() == name:
            return v
    return ""


def _is_json_mime(mime: str) -> bool:
    m = mime.split(";", 1)[0].strip().lower()
    return m == "application/json" or m.endswith("+json")


def _is_html(mime: str, body: str) -> bool:
    m = mime.split(";", 1)[0].strip().lower()
    return m in ("text/html", "application/xhtml+xml") or body.lstrip()[:15].lower().startswith(("<!doctype html", "<html"))


def _json(body: str | None) -> Any:
    if not body:
        return None
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        return None


def classify(status: int, headers: Iterable[tuple[str, str]], body: str | None,
             baseline_mime: str = "") -> str:
    hdrs = tuple(headers)
    mime = _header(hdrs, "content-type")
    text = body or ""
    if 300 <= status < 400 and _LOGIN_PATH.search(_header(hdrs, "location")):
        return "login_page"
    html = _is_html(mime, text)
    if html and (_PASSWORD_INPUT.search(text) or _LOGIN_FORM.search(text)):
        return "login_page"
    if 200 <= status < 300:
        if html or mime.lower().startswith("text/plain"):
            title = _TITLE.search(text)
            probe = title.group(1) if title else text[:2000]
            if _NOT_FOUND.search(probe):
                return "soft_404"
        if html and (_is_json_mime(baseline_mime) or _SPA_SHELL.search(text)):
            return "spa_fallback"
        data = _json(text) if (_is_json_mime(mime) or not mime) else None
        if isinstance(data, dict | list) and data:
            return "json_resource_response"
        if html and _ERROR_TITLE.search(text):
            return "generic_error_page"
        return "other"
    if status >= 500 or (html and _ERROR_TITLE.search(text)):
        return "generic_error_page"
    return "other"


def key_structure(body: str | None) -> frozenset[str] | None:
    """JSON key paths (arrays collapsed to `[]`), or None when the body is not JSON."""
    data = _json(body)
    if not isinstance(data, dict | list):
        return None
    out: set[str] = set()

    def walk(value: Any, path: str, depth: int) -> None:
        if depth > 32 or len(out) >= MAX_KEY_PATHS:
            return
        if isinstance(value, dict):
            for k, v in value.items():
                p = f"{path}.{k}" if path else str(k)
                out.add(p)
                walk(v, p, depth + 1)
        elif isinstance(value, list):
            for item in value:
                walk(item, f"{path}[]", depth + 1)

    walk(data, "", 0)
    return frozenset(out)


def compare_structure(baseline_body: str | None, replay_body: str | None) -> str:
    a, b = key_structure(baseline_body), key_structure(replay_body)
    if a is None or b is None:
        return "-"
    return "same" if a == b else "diverged"


def compare_status(baseline: int | None, replay: int | None) -> str:
    if baseline is None and replay is None:
        return "-"
    return observe(baseline, replay)


def review_priority(target_role: str, unauth_roles: Iterable[str], replay_status: int | None,
                    observation: str, status_cmp: str, structure_cmp: str) -> str:
    """Deterministic analyst ordering (R0 first). Not a severity and not a verdict."""
    if replay_status is None or not 200 <= replay_status < 300:
        return "R3"
    if observation != "json_resource_response":
        return "R3"
    if is_unauthenticated(target_role, unauth_roles):
        return "R0"
    if structure_cmp == "same":
        return "R1"
    return "R2"
