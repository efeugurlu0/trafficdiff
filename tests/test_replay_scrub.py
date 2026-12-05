"""v0.4 outbound scrubbing, auth swap isolation and the fail-closed pre-send gate."""

from __future__ import annotations

import base64
import json
from urllib.parse import parse_qsl

import pytest

from trafficdiff.config import AppConfig, ReplayConfig, load_config
from trafficdiff.importer import CapturedExchange
from trafficdiff.redactor import Redactor
from trafficdiff.replay.scrub import (
    OutboundRequest,
    Refused,
    RoleCredentials,
    ScrubPolicy,
    build_outbound,
    describe,
    pre_send_gate,
    source_secrets,
)

JWT_A = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlQUFBQUFB"
COOKIE_A = "sessA_CANARY_7f3a9b"
API_KEY_A = "akA_CANARY_1234567"
B_TOKEN = "Bearer B_ROLE_TOKEN_CANARY_99"


@pytest.fixture
def cfg(fixtures_dir) -> AppConfig:  # noqa: ANN001
    base = load_config(fixtures_dir.parent.parent / "config.yaml")
    return base.model_copy(update={"replay": ReplayConfig(allowed_hosts=["api.target.com"])})


def policy(cfg: AppConfig, mutations: bool = False, max_bytes: int = 64 * 1024, **replay: object) -> ScrubPolicy:
    rc = cfg.replay.model_copy(update=replay) if replay else cfg.replay
    return ScrubPolicy(rc, Redactor(cfg.redaction), mutations, max_bytes)


def ex(method: str = "GET", url: str = "https://api.target.com/api/users/42?page=2",
       headers: tuple[tuple[str, str], ...] | None = None, body: str | None = None, mime: str = "") -> CapturedExchange:
    hdrs = headers if headers is not None else (
        ("Authorization", f"Bearer {JWT_A}"), ("Cookie", f"sid={COOKIE_A}; theme=dark"),
        ("X-Api-Key", API_KEY_A), ("Accept", "application/json"), ("Origin", "https://api.target.com"),
        ("Referer", f"https://api.target.com/x?token={COOKIE_A}"), ("X-Requested-With", "XMLHttpRequest"),
        ("X-Custom-Trace", "abc"),
    )
    return CapturedExchange(method=method, url=url, host="api.target.com", path=url.split("?")[0][23:] or "/",
                            query_keys=(), status_code=200, request_headers=hdrs, response_headers=(),
                            response_mime="application/json", response_body="{}", request_body=body,
                            request_mime=mime)


B = RoleCredentials("B", headers={"Authorization": B_TOKEN})
UNAUTH = RoleCredentials("unauth")


def flat(req: OutboundRequest) -> str:
    return "\n".join([req.request_target, *(f"{n}: {v}" for n, v in req.headers),
                      (req.body or b"").decode()])


def test_source_credentials_never_carry_into_role_b(cfg: AppConfig) -> None:
    req = build_outbound(ex(), policy(cfg), B)
    text = flat(req)
    for canary in (JWT_A, COOKIE_A, API_KEY_A):
        assert canary not in text
    names = [n.lower() for n, _ in req.headers]
    assert "cookie" not in names and "x-api-key" not in names and "origin" not in names and "referer" not in names
    assert "x-custom-trace" not in names  # not on the forward allowlist
    assert dict(req.headers)["Authorization"] == B_TOKEN
    assert ("Accept-Encoding", "identity") in req.headers
    assert ("X-Requested-With", "XMLHttpRequest") in req.headers


def test_unauth_strips_every_auth_header(cfg: AppConfig) -> None:
    req = build_outbound(ex(), policy(cfg), UNAUTH)
    names = {n.lower() for n, _ in req.headers}
    assert not names & {"authorization", "cookie", "x-api-key", "proxy-authorization", "x-auth-token"}
    assert req.injected_values == ()


@pytest.mark.parametrize("header", ["AUTHORIZATION", "cookie", "X-AUTH-TOKEN", "x-csrf-token", "Proxy-Authorization",
                                    "X-Session-Id", "x-amz-security-token"])
def test_credential_headers_dropped_case_insensitive(cfg: AppConfig, header: str) -> None:
    req = build_outbound(ex(headers=((header, "CANARY_VALUE_123456"), ("Accept", "*/*"))), policy(cfg), UNAUTH)
    assert "CANARY_VALUE_123456" not in flat(req)


def test_forward_headers_cannot_name_credentials() -> None:
    for name in ("Cookie", "X-Auth-Token", "X-My-Session", "Host", "Accept-Encoding"):
        with pytest.raises(ValueError):
            ReplayConfig(forward_headers=[name])
    with pytest.raises(ValueError):
        ReplayConfig(extra_headers={"X-Api-Token": "x"})


def test_credentials_must_be_env_references() -> None:
    with pytest.raises(ValueError, match="env:"):
        ReplayConfig(credentials={"B": {"headers": {"Authorization": "Bearer literal"}}})
    ok = ReplayConfig(credentials={"B": {"headers": {"Authorization": "env:TD_B_AUTH"}, "query": {"api_key": "env:K"}}})
    assert ok.credentials["B"].env_vars() == ["K", "TD_B_AUTH"]
    with pytest.raises(ValueError):
        ReplayConfig(credentials={"B": {"headers": {"Host": "env:X"}}})


@pytest.mark.parametrize("param", ["access_token", "api_key", "token", "session", "secret", "sessionid", "csrf"])
def test_secret_query_param_without_replacement_refuses(cfg: AppConfig, param: str) -> None:
    with pytest.raises(Refused) as exc:
        build_outbound(ex(url=f"https://api.target.com/a?{param}=SRC_SECRET_VALUE&x=1"), policy(cfg), B)
    assert exc.value.code == "unresolved_secret_query_param"


def test_secret_query_param_replaced_by_role_value(cfg: AppConfig) -> None:
    creds = RoleCredentials("B", query={"access_token": "B_QUERY_TOKEN_CANARY"})
    req = build_outbound(ex(url="https://api.target.com/a?access_token=SRC_SECRET_VALUE&x=1", headers=()),
                         policy(cfg), creds)
    assert dict(parse_qsl(req.query)) == {"access_token": "B_QUERY_TOKEN_CANARY", "x": "1"}
    assert "SRC_SECRET_VALUE" not in flat(req)
    assert "B_QUERY_TOKEN_CANARY" not in req.masked_url() and "[ROLE_CREDENTIAL]" in req.masked_url()


def test_configured_secret_params_extend_rules(cfg: AppConfig) -> None:
    with pytest.raises(Refused):
        build_outbound(ex(url="https://api.target.com/a?sig=abcdefgh", headers=()), policy(cfg, secret_params=["sig"]),
                       UNAUTH)
    assert build_outbound(ex(url="https://api.target.com/a?sig=abcdefgh", headers=()), policy(cfg), UNAUTH)


def test_get_only_by_default(cfg: AppConfig) -> None:
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        with pytest.raises(Refused, match="method_requires_allow_mutations"):
            build_outbound(ex(method=method, headers=()), policy(cfg), UNAUTH)
    for method in ("TRACE", "CONNECT", "OPTIONS", "PROPFIND"):
        with pytest.raises(Refused, match="method_not_supported"):
            build_outbound(ex(method=method, headers=()), policy(cfg, mutations=True), UNAUTH)


def test_json_body_secrets_nested_objects_and_arrays(cfg: AppConfig) -> None:
    body = json.dumps({"name": "n", "items": [{"meta": {"password": "SRC_PW_CANARY"}}]})
    with pytest.raises(Refused, match="unresolved_secret_body_key"):
        build_outbound(ex("POST", body=body, mime="application/json", headers=()), policy(cfg, True), UNAUTH)
    creds = RoleCredentials("B", body={"password": "B_PW_CANARY"})
    req = build_outbound(ex("POST", body=body, mime="application/json", headers=()), policy(cfg, True), creds)
    assert json.loads(req.body or b"") == {"name": "n", "items": [{"meta": {"password": "B_PW_CANARY"}}]}
    assert ("Content-Type", "application/json") in req.headers


def test_form_body_secret_fields(cfg: AppConfig) -> None:
    body = "name=x&csrf_token=SRC_CSRF_CANARY"
    with pytest.raises(Refused, match="unresolved_secret_form_field"):
        build_outbound(ex("POST", body=body, mime="application/x-www-form-urlencoded", headers=()),
                       policy(cfg, True), UNAUTH)
    req = build_outbound(ex("POST", body=body, mime="application/x-www-form-urlencoded", headers=()),
                         policy(cfg, True), RoleCredentials("B", body={"csrf_token": "B_CSRF_CANARY"}))
    assert req.body == b"name=x&csrf_token=B_CSRF_CANARY"


@pytest.mark.parametrize("mime,body,code", [
    ("multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=f\r\n\r\nv\r\n--x--",
     "multipart_not_supported"),
    ("application/octet-stream", "\x00\x01binary", "body_type_not_supported"),
    ("text/plain", "hello", "body_type_not_supported"),
    ("", "a=b", "body_type_not_supported"),
    ("application/json", "{not json", "body_malformed"),
    ("application/x-www-form-urlencoded", "a=1&&=&b", "body_malformed"),
    ("application/json", '{"a": "�"}', "body_not_utf8"),
])
def test_unsafe_bodies_refused(cfg: AppConfig, mime: str, body: str, code: str) -> None:
    with pytest.raises(Refused) as exc:
        build_outbound(ex("POST", body=body, mime=mime, headers=()), policy(cfg, True), UNAUTH)
    assert exc.value.code == code


def test_body_size_limit_enforced_before_send(cfg: AppConfig) -> None:
    body = json.dumps({"x": "a" * 2000})
    with pytest.raises(Refused, match="request_body_too_large"):
        build_outbound(ex("POST", body=body, mime="application/json", headers=()), policy(cfg, True, 1000), UNAUTH)


def test_body_on_get_refused(cfg: AppConfig) -> None:
    with pytest.raises(Refused, match="body_on_safe_method"):
        build_outbound(ex("GET", body='{"a":1}', mime="application/json", headers=()), policy(cfg), UNAUTH)


def test_deeply_nested_json_fails_closed(cfg: AppConfig) -> None:
    body = "[" * 40 + "]" * 40
    with pytest.raises(Refused, match="body_too_deep"):
        build_outbound(ex("POST", body=body, mime="application/json", headers=()), policy(cfg, True), UNAUTH)


@pytest.mark.parametrize("url", [
    f"https://api.target.com/api/{JWT_A}",
    f"https://api.target.com/api?q={JWT_A}",
    "https://api.target.com/api?q=Bearer%20abcdefghijkl",
])
def test_token_shaped_values_refused(cfg: AppConfig, url: str) -> None:
    with pytest.raises(Refused):
        build_outbound(ex(url=url, headers=()), policy(cfg), UNAUTH)


def test_gate_blocks_source_cookie_value_reused_elsewhere(cfg: AppConfig) -> None:
    """A source credential value echoed in a non-secret field (URL-encoded) still blocks the send."""
    hdrs = (("Cookie", "sid=COOKIE+VALUE/ABC"), ("Accept", "*/*"))
    with pytest.raises(Refused, match="source_secret_detected"):
        build_outbound(ex(url="https://api.target.com/a?ref=COOKIE%2BVALUE%2FABC", headers=hdrs), policy(cfg), UNAUTH)


def test_gate_blocks_base64_and_basic_forms(cfg: AppConfig) -> None:
    basic = base64.b64encode(b"alice:SuperSecret99").decode()
    hdrs = (("Authorization", f"Basic {basic}"),)
    with pytest.raises(Refused, match="source_secret_detected"):
        build_outbound(ex(url="https://api.target.com/a?x=SuperSecret99", headers=hdrs), policy(cfg), UNAUTH)
    enc = base64.b64encode(COOKIE_A.encode()).decode()
    with pytest.raises(Refused, match="source_secret_detected"):
        build_outbound(ex(url=f"https://api.target.com/a?blob={enc}", headers=(("Cookie", f"s={COOKIE_A}"),)),
                       policy(cfg), UNAUTH)


def test_pre_send_gate_direct(cfg: AppConfig) -> None:
    req = build_outbound(ex(headers=()), policy(cfg), B)
    pre_send_gate(req, ["UNRELATED_SECRET"])
    with pytest.raises(Refused):
        pre_send_gate(req, ["api/users"])  # anything matching the outgoing text refuses
    assert "B_ROLE_TOKEN_CANARY_99" not in json.dumps(describe(req))


def test_header_injection_refused(cfg: AppConfig) -> None:
    with pytest.raises(Refused, match="header_malformed"):
        build_outbound(ex(headers=(("Accept", "x\r\nCookie: evil"),)), policy(cfg), UNAUTH)
    with pytest.raises(Refused, match="header_malformed"):
        build_outbound(ex(headers=()), policy(cfg), RoleCredentials("B", headers={"Authorization": "a\r\nb"}))


def test_unexpected_errors_refuse(cfg: AppConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    import trafficdiff.replay.scrub as scrub

    monkeypatch.setattr(scrub, "parse_qsl", lambda *a, **k: 1 / 0)
    with pytest.raises(Refused, match="scrub_failed"):
        build_outbound(ex(headers=()), policy(cfg), UNAUTH)


def test_source_secrets_collects_all_locations(cfg: AppConfig) -> None:
    body = json.dumps({"a": [{"refresh_token": "REFRESH_CANARY_1"}]})
    secrets = source_secrets(ex("POST", url="https://api.target.com/a?api_key=QUERYKEY_CANARY", body=body,
                                mime="application/json"), policy(cfg))
    for s in (JWT_A, COOKIE_A, API_KEY_A, "QUERYKEY_CANARY", "REFRESH_CANARY_1"):
        assert s in secrets


def test_describe_is_value_free(cfg: AppConfig) -> None:
    creds = RoleCredentials("B", headers={"Authorization": B_TOKEN}, query={"api_key": "QK_CANARY_B"})
    d = describe(build_outbound(ex(url="https://api.target.com/api/users/42?page=2&api_key=SRCKEY", headers=()), policy(cfg), creds))
    assert d["path"] == "/api/users/{id}" and d["query_keys"] == ["api_key", "page"]
    assert "QK_CANARY_B" not in json.dumps(d) and "B_ROLE_TOKEN" not in json.dumps(d)
