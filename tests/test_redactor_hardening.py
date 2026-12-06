"""Phase A hardening: nested JSON, URL-encoding, forms, multipart, base64, session/CSRF keys.

All values are synthetic. Every secret below uses the SECRET_ prefix so a
single scan proves nothing leaks.
"""

import base64
import json
import shutil
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus

import pytest
from typer.testing import CliRunner

from trafficdiff.cli import app
from trafficdiff.config import RedactionConfig, load_config
from trafficdiff.importer import CapturedExchange
from trafficdiff.redactor import EMAIL, JWT, REDACTED, Redactor

ROOT = Path(__file__).resolve().parent.parent
JWT_RAW = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJTRUNSRVRfand0In0.U0VDUkVUX3NpZw"


@pytest.fixture(scope="module")
def r() -> Redactor:
    return Redactor(load_config(ROOT / "config.yaml").redaction)


def _ex(body: str | None = None, mime: str = "application/json", url: str = "https://api.target.com/x",
        **kw: Any) -> CapturedExchange:
    base: dict[str, Any] = dict(
        method="GET", url=url, host="api.target.com", path=url.split("api.target.com", 1)[1].split("?")[0] or "/",
        query_keys=(), status_code=200, request_headers=(), response_headers=(), response_mime=mime,
        response_body=body,
    )
    base.update(kw)
    return CapturedExchange(**base)


def _clean(ex: CapturedExchange) -> str:
    blob = ex.model_dump_json()
    assert "SECRET_" not in blob, blob
    assert "eyJ" not in blob
    return blob


def b64(text: str, url: bool = False) -> str:
    enc = base64.urlsafe_b64encode if url else base64.b64encode
    return enc(text.encode()).decode()


# --- deeply nested JSON -----------------------------------------------------------------

def test_deeply_nested_secret_fields(r: Redactor) -> None:
    doc: Any = {"client_secret": "SECRET_deep", "id": 1}
    for i in range(60):
        doc = {"level": i, "child": doc, "list": [[{"x_csrf": "SECRET_arr"}]]}
    out = r.redact_exchange(_ex(json.dumps(doc)))
    _clean(out)
    body = json.loads(out.response_body or "")
    for _ in range(60):
        body = body["child"]
    assert body == {"client_secret": REDACTED, "id": 1}


def test_stringified_json_inside_string_leaf(r: Redactor) -> None:
    inner = json.dumps({"refresh_token": "SECRET_rt", "meta": {"user": "bob@example.test"}})
    out = r.redact_exchange(_ex(json.dumps({"payload": inner, "note": "plain"})))
    _clean(out)
    body = json.loads(out.response_body or "")
    assert json.loads(body["payload"]) == {"refresh_token": REDACTED, "meta": {"user": EMAIL}}
    assert body["note"] == "plain"


def test_unparseably_deep_json_fails_closed(r: Redactor) -> None:
    body = '{"a":' * 100_000 + '"SECRET_x"' + "}" * 100_000
    out = r.redact_exchange(_ex(body))
    assert out.response_body == REDACTED


# --- URL-encoded query strings and form bodies ------------------------------------------

def test_url_encoded_query_keys_and_values(r: Redactor) -> None:
    state = quote(json.dumps({"refresh_token": "SECRET_state"}))
    redirect = quote(quote("https://app.target.com/cb?id_token=SECRET_dbl&x=1", safe=""), safe="")
    url = (f"https://api.target.com/login?access%5Ftoken=SECRET_enc&user%5Bpassword%5D=SECRET_pw"
           f"&state={state}&next={redirect}&page=2")
    out = r.redact_exchange(_ex(url=url))
    _clean(out)
    assert out.url.startswith(f"https://api.target.com/login?access%5Ftoken={REDACTED}&user%5Bpassword%5D={REDACTED}")
    assert out.url.endswith("&page=2")


@pytest.mark.parametrize("mime", ["application/x-www-form-urlencoded; charset=utf-8", "text/plain"])
def test_form_urlencoded_body(r: Redactor, mime: str) -> None:
    body = ("username=bob&password=SECRET_pw&csrf_token=SECRET_csrf&remember=1"
            f"&profile={quote_plus(json.dumps({'api_key': 'SECRET_k'}))}&email=bob%40example.test")
    out = r.redact_exchange(_ex(body, mime=mime))
    _clean(out)
    text = out.response_body or ""
    assert text.startswith(f"username=bob&password={REDACTED}&csrf_token={REDACTED}&remember=1&profile=")
    assert "bob%40example.test" not in text and "example.test" not in text


def test_secrets_in_header_values(r: Redactor) -> None:
    ex = _ex(request_headers=(("Referer", "https://app.target.com/cb?access_token=SECRET_ref&x=1"),),
             response_headers=(("Location", "/home#id_token=SECRET_frag&state=ok"),
                               ("X-Upstream", "Basic dXNlcjpTRUNSRVRfYmFzaWM=")))
    out = r.redact_exchange(ex)
    _clean(out)
    assert dict(out.response_headers)["Location"] == f"/home#id_token={REDACTED}&state=ok"


def test_path_segments_redacted_and_kept_in_sync(r: Redactor) -> None:
    token = b64("admin:SECRET_reset", url=True).rstrip("=")
    out = r.redact_exchange(_ex(url=f"https://api.target.com/reset/{token}/users/bob@example.test"))
    _clean(out)
    assert out.path == f"/reset/{REDACTED}/users/{EMAIL}" and out.url.endswith(out.path)


# --- multipart/form-data --------------------------------------------------------------------

def _multipart(boundary: str) -> str:
    parts = [
        ('name="username"', "bob"),
        ('name="password"', "SECRET_mp_pw"),
        ('name="csrfmiddlewaretoken"', "SECRET_mp_csrf"),
        ('name="profile"\r\nContent-Type: application/json', json.dumps({"session": {"id": "SECRET_mp_s"}})),
        ('name="note"', "call me at bob@example.test, sid=SECRET_mp_sid"),
        ('name="avatar"; filename="me.png"\r\nContent-Type: image/png', "\x89PNG binary"),
    ]
    out = "".join(f"--{boundary}\r\nContent-Disposition: form-data; {h}\r\n\r\n{v}\r\n" for h, v in parts)
    return out + f"--{boundary}--\r\n"


@pytest.mark.parametrize("mime", ['multipart/form-data; boundary="XyZ123"', "application/octet-stream"])
def test_multipart_form_data(r: Redactor, mime: str) -> None:
    out = r.redact_exchange(_ex(_multipart("XyZ123"), mime=mime))
    _clean(out)
    text = out.response_body or ""
    assert 'name="username"\r\n\r\nbob\r\n' in text
    assert f'name="password"\r\n\r\n{REDACTED}\r\n' in text
    assert f'name="csrfmiddlewaretoken"\r\n\r\n{REDACTED}\r\n' in text
    assert "example.test" not in text and 'filename="me.png"' in text
    assert text.endswith("--XyZ123--\r\n") and text.count("--XyZ123") == 7


# --- base64-embedded secrets ------------------------------------------------------------------

@pytest.mark.parametrize(
    "value",
    [
        "Basic " + b64("alice:SECRET_basic"),
        "Bearer SECRET_opaque_bearer_value",
        b64("alice:SECRET_pair"),
        b64(json.dumps({"access_token": "SECRET_b64json"})),
        b64(json.dumps({"user": "SECRET_x@example.test"}), url=True).rstrip("="),
        b64(JWT_RAW),
        b64("access_token=SECRET_b64kv&x=1"),
    ],
)
def test_base64_embedded_secrets(r: Redactor, value: str) -> None:
    out = r.redact_exchange(_ex(json.dumps({"blob": value, "id": 3})))
    _clean(out)
    assert json.loads(out.response_body or "")["id"] == 3


@pytest.mark.parametrize(
    "value",
    [
        b64("just some harmless descriptive text"),
        b64("https://example.com/path/to/page"),
        base64.b64encode(bytes(range(200))).decode(),
        "a3f9c2e1b4d5f60718293a4b5c6d7e8f",
        "550e8400-e29b-41d4-a716-446655440000",
        "internationalization",
    ],
)
def test_base64_lookalikes_untouched(r: Redactor, value: str) -> None:
    out = r.redact_exchange(_ex(json.dumps({"v": value})))
    assert json.loads(out.response_body or "") == {"v": value}


# --- session / CSRF key variants -----------------------------------------------------------

VARIANTS = [
    "sid", "SID", "sess", "jsessionid", "JSESSIONID", "phpsessid", "PHPSESSID", "asp.net_sessionid",
    "ASP.NET_SessionId", "connect.sid", "xsrf", "XSRF-TOKEN", "csrf", "_csrf", "csrfmiddlewaretoken",
    "auth_token", "authToken", "access_token", "refresh_token", "id_token", "userSid",
]


@pytest.fixture(scope="module")
def bare() -> Redactor:
    """Config lists no keys at all: built-in session/CSRF coverage must still hold."""
    cfg = load_config(ROOT / "config.yaml").redaction
    return Redactor(RedactionConfig(**{**cfg.model_dump(), "sensitive_json_keys": []}))


@pytest.mark.parametrize("key", VARIANTS)
def test_session_and_csrf_variants_everywhere(bare: Redactor, key: str) -> None:
    assert bare.is_sensitive_key(key)
    q = quote(key, safe="")
    ex = _ex(
        json.dumps({"data": {key: "SECRET_json"}}),
        url=f"https://api.target.com/x?{q}=SECRET_query",
        request_headers=((f"X-{key}", "SECRET_header"), ("Cookie-Echo", f"{key}=SECRET_cookie; Path=/")),
    )
    _clean(bare.redact_exchange(ex))
    _clean(bare.redact_exchange(_ex(f"{q}=SECRET_form&a=1", mime="application/x-www-form-urlencoded")))
    mp = f'--b1\r\nContent-Disposition: form-data; name="{key}"\r\n\r\nSECRET_mp\r\n--b1--\r\n'
    _clean(bare.redact_exchange(_ex(mp, mime="multipart/form-data; boundary=b1")))


@pytest.mark.parametrize("key", ["side", "assessment", "inside", "president", "sidebar", "residence", "id"])
def test_lookalike_keys_not_sensitive(bare: Redactor, key: str) -> None:
    assert not bare.is_sensitive_key(key)
    out = bare.redact_exchange(_ex(json.dumps({key: "keep"})))
    assert json.loads(out.response_body or "") == {key: "keep"}


def test_jwt_placeholder_wins_over_base64_inside_jwt(r: Redactor) -> None:
    out = r.redact_exchange(_ex(json.dumps({"note": f"token {JWT_RAW} end"})))
    _clean(out)
    assert json.loads(out.response_body or "")["note"] == f"token {JWT} end"


# --- end to end: nothing raw reaches SQLite, reports or the matrix -------------------------

def _har_entry(url: str, body: str, mime: str, status: int = 200, post: dict[str, Any] | None = None,
               req_headers: list[tuple[str, str]] | None = None) -> dict[str, Any]:
    req: dict[str, Any] = {"method": "POST" if post else "GET", "url": url,
                           "headers": [{"name": n, "value": v} for n, v in (req_headers or [])]}
    if post:
        req["postData"] = post
    return {"request": req, "response": {
        "status": status, "headers": [{"name": "Content-Type", "value": mime}],
        "content": {"mimeType": mime, "text": body},
    }}


def _role_har(path: Path, variant: str) -> None:
    deep: Any = {"api_key": f"SECRET_deep_{variant}"}
    for i in range(30):
        deep = {"n": i, "c": deep}
    entries = [
        _har_entry(
            f"https://api.target.com/api/me?access%5Ftoken=SECRET_q_{variant}&page=1",
            json.dumps({"id": 1, "deep": deep, "blob": b64(f"alice:SECRET_b64_{variant}"),
                        "embedded": json.dumps({"id_token": f"SECRET_emb_{variant}"}),
                        **({"extra": {"sid": f"SECRET_sid_{variant}"}} if variant == "a" else {})}),
            "application/json",
            req_headers=[("Referer", f"https://app.target.com/?xsrf=SECRET_ref_{variant}"),
                         ("Authorization", "Basic " + b64(f"bob:SECRET_auth_{variant}"))],
        ),
        _har_entry("https://api.target.com/api/form",
                   f"user=bob&password=SECRET_form_{variant}&phpsessid=SECRET_php_{variant}",
                   "application/x-www-form-urlencoded",
                   post={"mimeType": "application/x-www-form-urlencoded",
                         "text": f"password=SECRET_post_{variant}&csrf=SECRET_postcsrf_{variant}"}),
        _har_entry("https://api.target.com/api/upload",
                   f'--zz\r\nContent-Disposition: form-data; name="connect.sid"\r\n\r\n'
                   f"SECRET_mp_{variant}\r\n--zz--\r\n",
                   "multipart/form-data; boundary=zz", status=200 if variant == "a" else 403,
                   post={"mimeType": "multipart/form-data; boundary=zz",
                         "text": f'--zz\r\nContent-Disposition: form-data; name="password"\r\n\r\n'
                                 f"SECRET_postmp_{variant}\r\n--zz--\r\n"}),
    ]
    path.write_text(json.dumps({"log": {"entries": entries}}))


def test_no_raw_secret_in_sqlite_reports_or_matrix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    shutil.copy(ROOT / "config.yaml", tmp_path / "config.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    _role_har(tmp_path / "a.har", "a")
    _role_har(tmp_path / "b.har", "b")
    run = CliRunner().invoke
    outputs = []
    for args in (
        ["init", "demo"],
        ["import", "har", "a.har", "-p", "demo", "-l", "A"],
        ["import", "har", "b.har", "-p", "demo", "-l", "B"],
        ["diff", "-p", "demo", "--a", "A", "--b", "B"],
        ["export", "-p", "demo", "-f", "md", "-o", "r.md"],
        ["export", "-p", "demo", "-f", "json", "-o", "r.json"],
        ["matrix", "-p", "demo", "--a", "A", "--b", "B"],
        ["matrix", "-p", "demo", "--a", "A", "--b", "B", "-f", "json"],
        ["list", "-p", "demo"],
    ):
        res = run(app, args)
        assert res.exit_code == 0, (args, res.output)
        outputs.append(res.output)
    conn = sqlite3.connect(tmp_path / ".trafficdiff" / "trafficdiff.db")
    dump = "\n".join(conn.iterdump())
    conn.close()
    report_json = (tmp_path / "r.json").read_text()
    for blob in (dump, (tmp_path / "r.md").read_text(), report_json, *outputs):
        assert "SECRET_" not in blob
        assert "eyJ" not in blob
    assert "[REDACTED]" in dump
    assert json.loads(report_json)["count"] >= 1  # findings were produced from the redacted data


# --- v1.3: provider secrets by shape -----------------------------------------------------------

def test_v13_provider_secrets_are_masked_everywhere_and_post_check_fails_closed(r: Redactor) -> None:
    from trafficdiff.importer import CapturedExchange
    from trafficdiff.redactor import KNOWN_SECRET_RE, SECRET

    secrets = ["AKIAZ7Q2XKPL4MNB8RTY", "sk_live_4eC39HqLyjWDarjtT1zdp7dcQ9",
               "ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5", "xoxb-2048-4096-Zq8Lm3Np5Rt7Vx9Bc1De",
               "SG.aB3dE5fG7hJ9kL1mN3pQ5r.Zq8Lm3Np5Rt7Vx9Bc1De3Fg5Hj7Kl9Mn1Pq3Rs5Tu",
               "AIzaSyZq8Lm3Np5Rt7Vx9Bc1De3Fg5Hj7Kl9Mn1",
               "-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEAq7BFUpkGp3\\n-----END RSA PRIVATE KEY-----"]
    js = ";".join(f'k{i}="{s}"' for i, s in enumerate(secrets))
    red = r
    ex = CapturedExchange(method="GET", url="https://h.example/app.js", host="h.example", path="/app.js",
                          query_keys=(), status_code=200, request_headers=(),
                          response_headers=(("X-Debug", secrets[0]),), response_mime="application/javascript",
                          response_body=js)
    out = red.redact_exchange(ex)
    for s in secrets:
        assert s not in (out.response_body or "") and s not in str(out.response_headers)
    assert out.response_body.count(SECRET) == len(secrets)
    assert not red.is_safely_redacted(ex) and red.is_safely_redacted(out)
    assert not KNOWN_SECRET_RE.search("api.target.com /api/v1/users AKIA sk_live_ short")
