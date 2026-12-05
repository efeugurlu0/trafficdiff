"""passive_security_observation analyzers: CORS, cache and JWT structural metadata."""

import base64
import json
import shutil
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from trafficdiff.cli import EXIT_OK, app
from trafficdiff.importer import CapturedExchange
from trafficdiff.jwtmeta import MAX_TOKENS, extract_jwt_metadata, token_metadata
from trafficdiff.observations import (
    SIGNAL,
    PassiveObservation,
    cors_profile,
    is_authenticated,
    passive_observations,
)

ROOT = Path(__file__).resolve().parent.parent
UNAUTH = ("unauth", "anonymous")
CLAIM_SECRET = "claim-value-synthetic-4471"
SIG_SECRET = "c2lnbmF0dXJlLXN5bnRoZXRpYy00NDcx"
runner = CliRunner()


def _b64(obj: Any) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def jwt(header: dict[str, Any], claims: dict[str, Any], sig: str = SIG_SECRET) -> str:
    return f"{_b64(header)}.{_b64(claims)}.{sig}"


ADMIN_JWT = jwt({"alg": "RS256", "kid": "k1"}, {"sub": CLAIM_SECRET, "roles": ["admin"], "tenant": "t"})
MEMBER_JWT = jwt({"alg": "RS256", "kid": "k1"}, {"sub": CLAIM_SECRET, "tenant": "t"})
NONE_JWT = jwt({"alg": "none"}, {"sub": CLAIM_SECRET}, "")


def _ex(path: str = "/api/me", status: int = 200, req: tuple[tuple[str, str], ...] = (),
        resp: tuple[tuple[str, str], ...] = (), mime: str = "application/json",
        jwt_meta: tuple[dict[str, Any], ...] = ()) -> CapturedExchange:
    return CapturedExchange(
        method="GET", url=f"https://api.target.com{path}", host="api.target.com", path=path, query_keys=(),
        status_code=status, request_headers=req, response_headers=resp, response_mime=mime,
        response_body="{}", jwt_metadata=jwt_meta,
    )


def _checks(obs: list[PassiveObservation]) -> set[tuple[str, tuple[str, ...]]]:
    return {(o.check, o.contexts) for o in obs}


AUTH = (("Authorization", "[REDACTED]"),)

# --- CORS --------------------------------------------------------------------------------------


@pytest.mark.parametrize(("req", "resp", "profile"), [
    ((), (), "absent"),
    ((), (("Access-Control-Allow-Origin", "*"),), "wildcard"),
    ((), (("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")), "wildcard+credentials"),
    ((), (("Access-Control-Allow-Origin", "null"), ("Access-Control-Allow-Credentials", "TRUE")), "null+credentials"),
    ((("Origin", "https://evil.example"),),
     (("Access-Control-Allow-Origin", "https://evil.example"), ("Access-Control-Allow-Credentials", "true")),
     "reflected+credentials"),
    ((("Origin", "https://evil.example"),), (("Access-Control-Allow-Origin", "https://app.target.com"),), "fixed"),
])
def test_cors_profile(req: Any, resp: Any, profile: str) -> None:
    assert cors_profile(_ex(req=req, resp=resp)) == profile


def test_cors_credential_observations() -> None:
    creds = ("Access-Control-Allow-Credentials", "true")
    obs = passive_observations({"member": [
        _ex("/a", resp=(("Access-Control-Allow-Origin", "*"), creds)),
        _ex("/b", resp=(("Access-Control-Allow-Origin", "null"), creds)),
        _ex("/c", req=(("Origin", "https://evil.example"),),
            resp=(("Access-Control-Allow-Origin", "https://evil.example"), creds)),
        _ex("/d", req=(("Origin", "https://app.target.com"),),  # same-site reflection: expected
            resp=(("Access-Control-Allow-Origin", "https://app.target.com"), creds)),
        _ex("/e", req=(("Origin", "https://evil.example"),),  # reflected without credentials
            resp=(("Access-Control-Allow-Origin", "https://evil.example"),)),
    ]})
    got = {(o.check, o.endpoint) for o in obs}
    assert got == {
        ("cors_wildcard_with_credentials", "GET api.target.com/a"),
        ("cors_null_origin_with_credentials", "GET api.target.com/b"),
        ("cors_reflected_origin_with_credentials", "GET api.target.com/c"),
    }
    assert all(o.review_priority == "R2" for o in obs)


def test_cors_divergence_across_contexts() -> None:
    obs = passive_observations({
        "admin": [_ex(resp=(("Access-Control-Allow-Origin", "https://app.target.com"),))],
        "guest": [_ex()],
        "member": [_ex(resp=(("Access-Control-Allow-Origin", "https://app.target.com"),))],
    })
    (div,) = [o for o in obs if o.check == "cors_divergence_across_contexts"]
    assert div.contexts == ("admin", "guest", "member") and div.review_priority == "R3"
    assert "guest: absent" in div.detail and "https://" not in div.detail  # profile only, no values
    assert passive_observations({"admin": [_ex()], "member": [_ex()]}) == []


# --- cache -------------------------------------------------------------------------------------

@pytest.mark.parametrize(("cc", "check"), [
    ("public, max-age=600", "cache_public_on_authenticated_response"),
    ("Public", "cache_public_on_authenticated_response"),
    ("max-age=60", "cache_missing_private_no_store"),
    (None, "cache_missing_private_no_store"),
    ("no-store", None), ("private, max-age=0", None), ("no-cache, no-store, must-revalidate", None),
])
def test_cache_on_authenticated_json(cc: str | None, check: str | None) -> None:
    resp = (("Cache-Control", cc),) if cc is not None else ()
    obs = passive_observations({"member": [_ex(req=AUTH, resp=resp)]}, UNAUTH)
    assert [o.check for o in obs] == ([check] if check else [])


@pytest.mark.parametrize(("ctx", "req", "status", "mime"), [
    ("unauth", AUTH, 200, "application/json"),       # unauthenticated context
    ("member", (), 200, "application/json"),          # no credential header
    ("member", AUTH, 403, "application/json"),        # not 2xx
    ("member", AUTH, 200, "text/html"),               # not JSON
])
def test_cache_not_flagged(ctx: str, req: Any, status: int, mime: str) -> None:
    ex = _ex(req=req, status=status, mime=mime, resp=(("Cache-Control", "public"),))
    assert passive_observations({ctx: [ex]}, UNAUTH) == []


def test_is_authenticated_uses_header_names_and_config() -> None:
    assert is_authenticated(_ex(req=(("Cookie", "[REDACTED]"),)), "member", UNAUTH)
    assert not is_authenticated(_ex(req=(("X-Session", "[REDACTED]"),)), "member", UNAUTH)
    assert is_authenticated(_ex(req=(("X-Session", "[REDACTED]"),)), "member", UNAUTH, {"x-session"})
    assert not is_authenticated(_ex(req=AUTH), "Anonymous", UNAUTH)


# --- JWT metadata (zero raw token storage) ------------------------------------------------------

def test_token_metadata_is_structure_only() -> None:
    meta = token_metadata(ADMIN_JWT, "request_header:authorization")
    assert meta == {"location": "request_header:authorization", "alg": "RS256", "kid_present": True,
                    "claim_keys": ["roles", "sub", "tenant"]}
    text = json.dumps(meta)
    assert CLAIM_SECRET not in text and SIG_SECRET not in text and "k1" not in text


def test_token_metadata_edge_cases() -> None:
    assert token_metadata("not.a.jwt", "x") is None
    assert token_metadata(f"{_b64([1])}.{_b64({})}.s", "x") is None  # header not an object
    odd = token_metadata(jwt({"alg": "<script>" * 5}, {"a": 1}), "x")
    assert odd is not None and odd["alg"] == "unknown"
    opaque = token_metadata(f"{_b64({'alg': 'dir', 'enc': 'A256GCM'})}.bm90LWpzb24.s", "x")
    assert opaque is not None and opaque["claim_keys"] is None
    pii_key = token_metadata(jwt({"alg": "HS256"}, {"alice@example.test": True}), "x")
    assert pii_key is not None and pii_key["claim_keys"] == ["[EMAIL]"]


def test_extract_from_headers_cookies_and_bodies() -> None:
    ex = CapturedExchange(
        method="POST", url=f"https://api.target.com/cb?id_token={MEMBER_JWT}", host="api.target.com", path="/cb",
        query_keys=("id_token",), status_code=200,
        request_headers=(("Authorization", f"Bearer {ADMIN_JWT}"), ("Cookie", f"s={NONE_JWT}")),
        response_headers=(("Set-Cookie", f"t={ADMIN_JWT}; HttpOnly"),), response_mime="application/json",
        response_body=json.dumps({"access_token": ADMIN_JWT}), request_body=json.dumps({"t": MEMBER_JWT}),
    )
    metas = extract_jwt_metadata(ex)
    assert {m["location"] for m in metas} == {
        "request_header:authorization", "request_header:cookie", "request_url", "request_body",
        "response_header:set-cookie", "response_body"}
    dumped = json.dumps(metas)
    for secret in (ADMIN_JWT, MEMBER_JWT, NONE_JWT, CLAIM_SECRET, SIG_SECRET):
        assert secret not in dumped
    assert extract_jwt_metadata(ex) == metas  # deterministic


def test_extract_caps_tokens() -> None:
    body = " ".join(jwt({"alg": "HS256"}, {f"c{i}": 1}) for i in range(MAX_TOKENS + 5))
    ex = _ex()
    assert len(extract_jwt_metadata(ex.model_copy(update={"response_body": body}))) == MAX_TOKENS


def _meta(token: str) -> tuple[dict[str, Any], ...]:
    m = token_metadata(token, "request_header:authorization")
    assert m is not None
    return (m,)


def test_jwt_observations() -> None:
    obs = passive_observations({
        "admin": [_ex(jwt_meta=_meta(ADMIN_JWT))],
        "member": [_ex(jwt_meta=_meta(MEMBER_JWT))],
        "legacy": [_ex(jwt_meta=_meta(NONE_JWT))],
    })
    checks = {o.check: o for o in obs}
    assert checks["jwt_alg_none"].contexts == ("legacy",) and checks["jwt_alg_none"].review_priority == "R2"
    claims = checks["jwt_claim_set_divergence"]
    assert "admin: roles" in claims.detail and claims.review_priority == "R3"
    assert "alg=none" in checks["jwt_header_divergence"].detail
    assert CLAIM_SECRET not in json.dumps([o.to_dict() for o in obs])


def test_identical_jwt_structure_is_quiet() -> None:
    assert passive_observations({"a": [_ex(jwt_meta=_meta(MEMBER_JWT))], "b": [_ex(jwt_meta=_meta(MEMBER_JWT))]}) == []


def test_observation_dict_and_ordering() -> None:
    o = PassiveObservation("jwt_alg_none", "loc", ("a",), "d")
    assert o.to_dict()["signal"] == SIGNAL == "passive_security_observation"
    creds = ("Access-Control-Allow-Credentials", "true")
    obs = passive_observations({"m": [_ex("/z", req=AUTH, resp=(("Access-Control-Allow-Origin", "*"), creds)),
                                      _ex("/a", req=AUTH, resp=(("Cache-Control", "max-age=5"),))]}, UNAUTH)
    assert [x.review_priority for x in obs] == sorted(x.review_priority for x in obs)


# --- end-to-end --------------------------------------------------------------------------------

def _entry(path: str, req: list[tuple[str, str]], resp: list[tuple[str, str]]) -> dict[str, Any]:
    hdr = lambda pairs: [{"name": n, "value": v} for n, v in pairs]  # noqa: E731
    return {"request": {"method": "GET", "url": f"https://api.target.com{path}", "headers": hdr(req)},
            "response": {"status": 200, "headers": hdr([("Content-Type", "application/json"), *resp]),
                         "content": {"mimeType": "application/json", "text": "{\"ok\": true}"}}}


def test_cli_signals_include_passive_observations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    shutil.copy(ROOT / "config.yaml", tmp_path / "config.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    har = lambda es: json.dumps({"log": {"entries": es}})  # noqa: E731
    cors = [("Access-Control-Allow-Origin", "https://evil.example"), ("Access-Control-Allow-Credentials", "true")]
    (tmp_path / "a.har").write_text(har([_entry(
        "/api/me", [("Authorization", f"Bearer {ADMIN_JWT}"), ("Origin", "https://evil.example")],
        [("Cache-Control", "public"), *cors])]))
    (tmp_path / "b.har").write_text(har([_entry("/api/me", [("Authorization", f"Bearer {MEMBER_JWT}")],
                                                [("Cache-Control", "private")])]))
    run = lambda *a: runner.invoke(app, list(a))  # noqa: E731
    run("init", "o")
    run("import", "a.har", "-p", "o", "-l", "admin")
    run("import", "b.har", "-p", "o", "-l", "member")
    out = run("signals", "-p", "o", "--a", "admin", "--b", "member", "-f", "json")
    assert out.exit_code == EXIT_OK
    checks = {o["check"] for o in json.loads(out.output)["passive_security_observations"]}
    assert checks == {"cors_reflected_origin_with_credentials", "cache_public_on_authenticated_response",
                      "cors_divergence_across_contexts", "jwt_claim_set_divergence"}
    md = run("signals", "-p", "o", "--a", "admin", "--b", "member").output
    assert "## Passive security observations" in md and "passive_security_observation" in md
    conn = sqlite3.connect(tmp_path / ".trafficdiff" / "trafficdiff.db")
    metas = [json.loads(r[0]) for r in conn.execute("SELECT jwt_metadata FROM captures ORDER BY id")]
    conn.close()
    assert metas[0][0]["claim_keys"] == ["roles", "sub", "tenant"]
    raw = (tmp_path / ".trafficdiff" / "trafficdiff.db").read_bytes()
    for secret in (ADMIN_JWT, MEMBER_JWT, CLAIM_SECRET, SIG_SECRET):
        assert secret.encode() not in raw
    run("export", "-p", "o", "-f", "json", "-o", "r.json", "--a", "admin", "--b", "member")
    doc = json.loads((tmp_path / "r.json").read_text())
    assert doc["review_signals"]["passive_security_observations"]


def test_redactor_keeps_only_boolean_cors_credentials_flag() -> None:
    from trafficdiff.config import load_config
    from trafficdiff.redactor import Redactor
    r = Redactor(load_config(ROOT / "config.yaml").redaction)
    ex = _ex(resp=(("Access-Control-Allow-Credentials", "true"),))
    assert r.redact_exchange(ex).response_headers == (("Access-Control-Allow-Credentials", "true"),)
    odd = _ex(resp=(("Access-Control-Allow-Credentials", "s3cr3t-synthetic"),))
    assert r.redact_exchange(odd).response_headers == (("Access-Control-Allow-Credentials", "[REDACTED]"),)


@pytest.mark.parametrize(("host", "domain"), [
    ("api.victim.co.uk", "victim.co.uk"), ("victim.co.uk", "victim.co.uk"), ("a.b.shop.com.tr", "shop.com.tr"),
    ("api.target.com", "target.com"), ("target.com", "target.com"), ("co.uk", "co.uk"), ("WWW.Ex.Co.JP.", "ex.co.jp"),
])
def test_registrable_domain(host: str, domain: str) -> None:
    from trafficdiff.observations import registrable_domain
    assert registrable_domain(host) == domain


@pytest.mark.parametrize(("host", "origin", "flagged"), [
    ("api.victim.co.uk", "https://attacker.co.uk", True),      # different sites under co.uk
    ("api.victim.com.tr", "https://evil.com.tr", True),
    ("api.victim.com.au", "https://x.attacker.com.au", True),
    ("api.shop.co.jp", "https://evil.co.jp", True),
    ("api.example.com.br", "https://other.com.br", True),
    ("api.example.co.in", "https://other.co.in", True),
    ("api.example.co.nz", "https://other.co.nz", True),
    ("api.example.co.za", "https://other.co.za", True),
    ("api.victim.org.uk", "https://evil.org.uk", True),
    ("api.uni.ac.uk", "https://other.ac.uk", True),
    ("api.ministry.gov.tr", "https://other.gov.tr", True),
    ("api.school.edu.tr", "https://evil.edu.tr", True),
    ("api.ngo.org.tr", "https://evil.org.tr", True),
    ("api.target.com", "https://evil.example", True),
    ("api.victim.co.uk", "https://app.victim.co.uk", False),   # same registrable domain
    ("api.shop.com.tr", "https://www.shop.com.tr", False),
    ("api.target.com", "https://app.target.com", False),
    ("api.target.com", "https://target.com", False),
])
def test_reflected_origin_same_site_heuristic(host: str, origin: str, flagged: bool) -> None:
    ex = CapturedExchange(
        method="GET", url=f"https://{host}/x", host=host, path="/x", query_keys=(), status_code=200,
        request_headers=(("Origin", origin),),
        response_headers=(("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")),
        response_mime="application/json", response_body="{}",
    )
    checks = {o.check for o in passive_observations({"m": [ex]})}
    assert ("cors_reflected_origin_with_credentials" in checks) is flagged
