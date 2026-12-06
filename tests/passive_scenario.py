"""Shared builders for the v1.2 passive signal engine tests (no network, no Playwright).

Every secret / PII position carries a canary that must never reach SQLite, a report or
any CLI output: the engine stores names, kinds and pattern IDs only.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import yaml

from trafficdiff.config import load_config
from trafficdiff.importer import CapturedExchange
from trafficdiff.passive.facts import extract_facts
from trafficdiff.passive.rules import FACTS_VERSION
from trafficdiff.redactor import Redactor
from trafficdiff.storage import CaptureRow

ROOT = Path(__file__).resolve().parent.parent
HOST = "app.target.com"


def b64url(obj: Any) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def jwt(header: dict[str, Any], payload: dict[str, Any], sig: str = "c2lnbmF0dXJlQ2FuYXJ5") -> str:
    return f"{b64url(header)}.{b64url(payload)}.{sig}"


CANARY = {
    "redirect_path": "ZqP12RedirectPathCanary01",
    "webhook_path": "ZqP12WebhookPathCanary02",
    "reflect": "ZqP12ReflectCanary03",
    "session": "ZqP12SessionCookieCanary04",
    "secret_value": "ZqP12SecretValueCanary05",
    "hash_value": "ZqP12PasswordHashCanary06",
    "jwt_sub": "ZqP12JwtSubjectCanary07",
    "email": "p12.canary.person@example.test",
    "evil_host": "zqp12-attacker-canary.test",
    "button_text": "ZqP12ButtonTextCanary08",
}
LONG_JWT = jwt({"alg": "HS256", "typ": "JWT", "jku": "https://keys.example/jwks.json"},
               {"sub": CANARY["jwt_sub"], "iat": 1700000000, "exp": 1700000000 + 30 * 86400,
                "email": CANARY["email"]})
# secret / PII canaries: never in SQLite, facts or any output
SECRETS = (CANARY["session"], CANARY["secret_value"], CANARY["hash_value"], CANARY["jwt_sub"], CANARY["email"],
           LONG_JWT)

_redactor: Redactor | None = None


def redactor() -> Redactor:
    global _redactor
    if _redactor is None:
        _redactor = Redactor(load_config(ROOT / "config.yaml").redaction)
    return _redactor


def exchange(method: str = "GET", url: str = f"https://{HOST}/", status: int = 200, *,
             req_headers: tuple[tuple[str, str], ...] = (), resp_headers: tuple[tuple[str, str], ...] = (),
             mime: str = "application/json", body: str | None = "{}", req_body: str | None = None,
             req_mime: str = "") -> CapturedExchange:
    from urllib.parse import parse_qsl, urlsplit
    parts = urlsplit(url)
    return CapturedExchange(
        method=method, url=url, host=parts.hostname or HOST, path=parts.path or "/",
        query_keys=tuple(sorted({k for k, _ in parse_qsl(parts.query)})), status_code=status,
        request_headers=req_headers, response_headers=resp_headers, response_mime=mime, response_body=body,
        request_body=req_body, request_mime=req_mime,
    )


def facts(ex: CapturedExchange) -> dict[str, Any]:
    return extract_facts(ex, redactor().is_sensitive_key)


_next_id = [0]


def row(ex: CapturedExchange, role: str = "A", *, with_facts: bool = True, origin: str = "capture",
        jwt_metadata: tuple[dict[str, Any], ...] = (), key_paths: tuple[str, ...] = ()) -> CaptureRow:
    """A stored-capture stand-in: facts from the raw exchange, everything else as given."""
    _next_id[0] += 1
    return CaptureRow(
        role_label=role, source_file="t.har", method=ex.method, url=ex.url, host=ex.host, path=ex.path,
        query_keys=ex.query_keys, status_code=ex.status_code, request_headers=ex.request_headers,
        response_headers=ex.response_headers, response_mime=ex.response_mime, response_body=ex.response_body,
        request_key_paths=key_paths, jwt_metadata=jwt_metadata, origin=origin,
        passive_facts=facts(ex) if with_facts else {}, facts_version=FACTS_VERSION if with_facts else 0,
        id=_next_id[0], project_id=1, endpoint_id=None, imported_at="2026-12-06T00:00:00+00:00",
    )


# --- HAR workspace for CLI tests ------------------------------------------------------------------

def _hdr(pairs: list[tuple[str, str]]) -> list[dict[str, str]]:
    return [{"name": n, "value": v} for n, v in pairs]


def har_entry(method: str, url: str, status: int, mime: str, text: str, *,
              req_headers: list[tuple[str, str]] | None = None, resp_headers: list[tuple[str, str]] | None = None,
              post: tuple[str, str] | None = None) -> dict[str, Any]:
    req: dict[str, Any] = {"method": method, "url": url, "headers": _hdr(req_headers or [])}
    if post:
        req["postData"] = {"mimeType": post[0], "text": post[1]}
    return {"request": req, "response": {
        "status": status, "headers": _hdr([("Content-Type", mime), *(resp_headers or [])]),
        "content": {"mimeType": mime, "text": text}}}


def passive_har(role: str = "A", repeats: int = 1) -> dict[str, Any]:
    auth = [("Authorization", f"Bearer {LONG_JWT}"), ("Cookie", f"sessionid={CANARY['session']}")]
    evil = f"https://{CANARY['evil_host']}/{CANARY['redirect_path']}"
    entries = []
    for i in range(repeats):
        entries += [
            # open redirect: absolute cross-site URL echoed in Location
            har_entry("GET", f"https://{HOST}/auth/continue?next={evil}&n={i}", 302, "text/html", "",
                      req_headers=auth, resp_headers=[("Location", evil)]),
            # SSRF: webhook URL to a private address in a JSON write body
            har_entry("POST", f"https://{HOST}/api/integrations", 201, "application/json",
                      json.dumps({"id": 7, "status": "created"}), req_headers=auth,
                      post=("application/json", json.dumps(
                          {"name": "hook", "webhook_url": f"http://10.0.0.12/{CANARY['webhook_path']}",
                           "is_admin": True}))),
            # reflection: angle brackets unescaped in HTML, weak CSP, weak session cookie
            har_entry("GET", f"https://{HOST}/search?q=<b>{CANARY['reflect']}</b>&page=2&lang=en", 200,
                      "text/html", f"<html><body><h1>Results for <b>{CANARY['reflect']}</b></h1>page 2</body></html>",
                      req_headers=auth, resp_headers=[
                          ("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'"),
                          ("Set-Cookie", f"sessionid={CANARY['session']}; Path=/")]),
            # exposure: stack trace + sensitive key with a value
            har_entry("GET", f"https://{HOST}/api/debug/{100 + i}", 500, "application/json", json.dumps({
                "error": "Traceback (most recent call last):\n  File \"/srv/www/app.py\", line 3",
                "user": {"email": CANARY["email"], "password_hash": CANARY["hash_value"],
                         "api_key": CANARY["secret_value"], "role": "member"}}), req_headers=auth),
            # CORS: cross-site Origin reflected with credentials
            har_entry("GET", f"https://{HOST}/api/me", 200, "application/json", json.dumps({"role": "member"}),
                      req_headers=[*auth, ("Origin", f"https://{CANARY['evil_host']}")],
                      resp_headers=[("Access-Control-Allow-Origin", f"https://{CANARY['evil_host']}"),
                                    ("Access-Control-Allow-Credentials", "true")]),
        ]
    return {"log": {"version": "1.2", "creator": {"name": "t", "version": "1"}, "entries": entries}}


def build_workspace(work: Path, repeats: int = 1) -> Path:
    cfg = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))
    cfg["scope"]["allowed_hosts"] = [HOST]
    (work / "config.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    (work / "a.har").write_text(json.dumps(passive_har("A", repeats)), encoding="utf-8")
    return work
