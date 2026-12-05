import json
from pathlib import Path
from typing import Any

import pytest

from trafficdiff.config import load_config
from trafficdiff.importer import CapturedExchange
from trafficdiff.redactor import COOKIE, EMAIL, JWT, PHONE, REDACTED, Redactor

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def redactor() -> Redactor:
    return Redactor(load_config(ROOT / "config.yaml").redaction)


@pytest.fixture(scope="module")
def leak() -> dict[str, Any]:
    return json.loads((Path(__file__).parent / "fixtures" / "redaction_leak_check.json").read_text())


def _exchange(raw: dict[str, Any]) -> CapturedExchange:
    return CapturedExchange(
        **{
            **raw,
            "query_keys": tuple(raw["query_keys"]),
            "request_headers": tuple(tuple(h) for h in raw["request_headers"]),
            "response_headers": tuple(tuple(h) for h in raw["response_headers"]),
        }
    )


def _ex(body: str | None = None, url: str = "https://api.target.com/x", **kw: Any) -> CapturedExchange:
    base: dict[str, Any] = dict(
        method="GET", url=url, host="api.target.com", path="/x", query_keys=(), status_code=200,
        request_headers=(), response_headers=(), response_mime="application/json", response_body=body,
    )
    base.update(kw)
    return CapturedExchange(**base)


@pytest.fixture(scope="module")
def redacted(redactor: Redactor, leak: dict[str, Any]) -> CapturedExchange:
    return redactor.redact_exchange(_exchange(leak["exchange"]))


def _dump(ex: CapturedExchange) -> str:
    return ex.model_dump_json()


# --- security-critical: nothing leaks ----------------------------------------

def test_leak_check_no_secret_survives(redacted: CapturedExchange, leak: dict[str, Any]) -> None:
    blob = _dump(redacted)
    for secret in (
        leak["jwt"], leak["email"], "alice.synthetic%40example.test", leak["phone"],
        "s3cr3tSyntheticSessionValue", "synthetic-api-key-123", "hunter2-synthetic",
        "rt-synthetic-0001", "sess-synthetic",
    ):
        assert secret not in blob, secret
    # JWT header segment alone must not survive anywhere either
    assert "eyJ" not in blob


def test_sensitive_request_headers(redacted: CapturedExchange) -> None:
    h = dict(redacted.request_headers)
    assert h["Authorization"] == REDACTED
    assert h["Cookie"] == REDACTED
    assert h["X-API-Key"] == REDACTED
    assert h["X-Forwarded-Token"] == REDACTED  # name contains a sensitive key
    assert h["Accept"] == "application/json"


def test_set_cookie_kept_as_placeholder(redacted: CapturedExchange) -> None:
    names = [n for n, _ in redacted.response_headers]
    assert names == ["Content-Type", "Set-Cookie", "ETag", "X-Debug-Jwt"]  # order/presence kept
    h = dict(redacted.response_headers)
    assert h["Set-Cookie"] == COOKIE
    assert h["X-Debug-Jwt"] == JWT


def test_query_values_redacted_keys_kept(redacted: CapturedExchange) -> None:
    assert redacted.url == (
        f"https://api.target.com/api/users/42?access_token={REDACTED}&email={EMAIL}&page=2"
    )
    assert redacted.query_keys == ("access_token", "email", "page")


def test_json_body_structure_preserved(redacted: CapturedExchange, leak: dict[str, Any]) -> None:
    body = json.loads(redacted.response_body or "")
    original = json.loads(leak["exchange"]["response_body"])
    assert list(body) == list(original)
    assert body["password"] == REDACTED
    assert body["refresh_token"] == REDACTED
    assert body["email"] == EMAIL
    assert body["phone"] == PHONE
    # nested under sensitive key: every leaf hidden, shape and nulls kept
    assert body["session"] == {"id": REDACTED, "expires": REDACTED, "flags": [REDACTED, None]}
    assert body["items"] == [{"id": 1, "api_key": REDACTED}, {"id": 2, "api_key": REDACTED}]
    assert body["profile"]["bio"] == f"contact {EMAIL}, token {JWT}"
    assert body["name"] == "Alice Synthetic" and body["id"] == 42


def test_phase_b_values_left_alone(redacted: CapturedExchange, leak: dict[str, Any]) -> None:
    """Collision safety: hex IDs, timestamps and hosts belong to Phase B / stay as-is."""
    body = json.loads(redacted.response_body or "")
    assert body["object_id"] == leak["hex_id"]
    assert body["created_at"] == "2024-01-15T10:20:30Z"
    assert body["updated"] == 1700000000
    assert body["profile"]["host"] == "api.target.com"
    assert dict(redacted.response_headers)["ETag"] == f'"{leak["hex_id"]}"'


# --- happy path / ordering ---------------------------------------------------

def test_clean_exchange_unchanged(redactor: Redactor) -> None:
    ex = _ex('{"id": 7, "items": [], "host": "a.b.target.com"}', request_headers=(("Accept", "*/*"),))
    out = redactor.redact_exchange(ex)
    assert json.loads(out.response_body or "") == {"id": 7, "items": [], "host": "a.b.target.com"}
    assert out.request_headers == ex.request_headers and out.url == ex.url


def test_steps_follow_configured_order(redactor: Redactor) -> None:
    assert list(redactor.cfg.placeholder_order.phase_a_redactor) == [
        "sensitive_headers", "set_cookie", "sensitive_json_keys_pii", "jwt",
    ]


def test_header_names_case_insensitive(redactor: Redactor) -> None:
    ex = _ex(request_headers=(("authorization", "Basic abc"), ("proxy-authorization", "x")),
             response_headers=(("set-cookie", "a=b"),))
    out = redactor.redact_exchange(ex)
    assert out.request_headers == (("authorization", REDACTED), ("proxy-authorization", REDACTED))
    assert out.response_headers == (("set-cookie", COOKIE),)


# --- edge cases ---------------------------------------------------------------

@pytest.mark.parametrize("body", [None, ""])
def test_missing_or_empty_body(redactor: Redactor, body: str | None) -> None:
    assert redactor.redact_exchange(_ex(body)).response_body == body


def test_non_json_body_key_values_and_jwt(redactor: Redactor) -> None:
    jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0."  # unsigned (alg none)
    body = f"<p>password=hunter2&amp;next=/home user=bob@example.test</p> {jwt}"
    out = redactor.redact_exchange(_ex(body, response_mime="text/html")).response_body or ""
    assert "hunter2" not in out and "bob@example.test" not in out and "eyJ" not in out
    assert f"password={REDACTED}" in out and "next=/home" in out and JWT in out


def test_top_level_json_array(redactor: Redactor) -> None:
    out = redactor.redact_exchange(_ex('[{"token": "t"}, {"name": "x"}]')).response_body
    assert json.loads(out or "") == [{"token": REDACTED}, {"name": "x"}]


def test_email_keys_redacted_without_collision(redactor: Redactor) -> None:
    out = redactor.redact_exchange(_ex('{"a@example.test": 1, "b@example.test": 2}')).response_body
    data = json.loads(out or "")
    assert len(data) == 2 and "example.test" not in (out or "")


def test_dotted_non_jwt_strings_not_flagged(redactor: Redactor) -> None:
    text = '{"v": "api.target.com", "f": "report.final.pdf", "ver": "1.2.3"}'
    assert json.loads(redactor.redact_exchange(_ex(text)).response_body or "") == json.loads(text)


@pytest.mark.parametrize("value", ["1700000000", "1700000000123", "2024-01-15", "192.168.100.200"])
def test_phone_does_not_eat_timestamps_or_dates(redactor: Redactor, value: str) -> None:
    assert redactor.redact_pii_text(value) == value
