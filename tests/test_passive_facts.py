"""v1.2 value-free fact extraction (pre-redaction, in memory): true positives and FP suppression."""

from __future__ import annotations

import json

import pytest

from passive_scenario import CANARY, HOST, LONG_JWT, exchange, facts, jwt
from trafficdiff.passive import rules as R
from trafficdiff.passive.facts import csp_issues, host_relation, request_values, value_kind

EVIL = f"https://{CANARY['evil_host']}/{CANARY['redirect_path']}"


def _assert_value_free(f: dict) -> None:
    text = json.dumps(f)
    for v in (*CANARY.values(), LONG_JWT, "10.0.0.12"):
        assert v not in text, v


# --- URL-valued parameters ----------------------------------------------------------------------

def test_redirect_param_with_location_echo() -> None:
    ex = exchange(url=f"https://{HOST}/login?next={EVIL}", status=302, mime="text/html", body="",
                  resp_headers=(("Location", EVIL),))
    (p,) = facts(ex)["params"]
    assert p == {"loc": "query", "name": "next", "kind": "abs_url", "rel": "cross_site", "echo": "full",
                 "redirect": True, "fetch": False}
    _assert_value_free(facts(ex))


@pytest.mark.parametrize(("value", "kind", "rel"), [
    ("/account/home", "rel_path", "same_host"),
    ("//evil.example/x", "scheme_rel", "cross_site"),
    ("https://cdn.target.com/x", "abs_url", "same_site"),
    (f"https://{HOST}/x", "abs_url", "same_host"),
    ("https%3A%2F%2Fevil.example%2F", "abs_url", "cross_site"),
])
def test_value_kinds(value: str, kind: str, rel: str) -> None:
    (p,) = facts(exchange(url=f"https://{HOST}/go?return_to={value}"))["params"]
    assert (p["kind"], p["rel"], p["echo"]) == (kind, rel, "none")


def test_name_only_matches_never_produce_facts() -> None:
    ex = exchange(url=f"https://{HOST}/go?next=dashboard&url=hello&redirect=1&callback=cb123")
    assert "params" not in facts(ex)


def test_non_sink_names_are_ignored_even_with_urls() -> None:
    assert "params" not in facts(exchange(url=f"https://{HOST}/x?q={EVIL}&title=https://a.example"))


def test_ssrf_json_body_private_ip() -> None:
    body = json.dumps({"cfg": {"webhook_url": "http://10.0.0.12/hook", "image_url": "http://169.254.169.254/"}})
    f = facts(exchange("POST", f"https://{HOST}/api/hooks", req_body=body, req_mime="application/json"))
    by = {p["name"]: p for p in f["params"]}
    assert by["webhook_url"]["rel"] == "private_ip" and by["webhook_url"]["loc"] == "json"
    assert by["image_url"]["rel"] == "metadata_ip" and by["image_url"]["fetch"]
    _assert_value_free(f)


def test_form_body_and_sensitive_names_skipped() -> None:
    body = "callback_url=https%3A%2F%2Fhooks.example%2Fx&token_url=https%3A%2F%2Fa.example%2F"
    f = facts(exchange("POST", f"https://{HOST}/f", req_body=body, req_mime="application/x-www-form-urlencoded"))
    assert [p["name"] for p in f["params"]] == ["callback_url"]  # token_url is a sensitive name


def test_value_kind_helpers() -> None:
    assert value_kind("10.1.2.3:8080") == ("ip", "10.1.2.3")
    assert value_kind("internal.example.com") == ("host", "internal.example.com")
    assert value_kind("just text") == ("other", None)
    assert host_relation("127.0.0.1", HOST) == "loopback_ip"
    assert host_relation("8.8.8.8", HOST) == "public_ip"


# --- reflection --------------------------------------------------------------------------------

def _html(q: str, body: str, mime: str = "text/html; charset=utf-8", status: int = 200) -> dict:
    return facts(exchange(url=f"https://{HOST}/s?q={q}", mime=mime, body=body, status=status))


def test_reflection_angle_unescaped() -> None:
    v = f"<i>{CANARY['reflect']}</i>"
    (r,) = _html(v, f"<p>You searched {v}</p>")["reflections"]
    assert r == {"loc": "query", "name": "q", "ctx": "html_text", "chars": "angle"}


def test_reflection_contexts() -> None:
    v = CANARY["reflect"]
    assert _html(v, f"<script>var q = '{v}';</script>")["reflections"][0]["ctx"] == "script"
    assert _html(v, f'<input value="{v}">')["reflections"][0]["ctx"] == "attr"
    q = f'"{v}'
    assert _html(q, f'<input value="{q}">')["reflections"][0]["chars"] == "quote"
    assert _html(v, f"callback({v})", mime="application/javascript")["reflections"][0]["ctx"] == "js"


def test_reflection_most_dangerous_context_wins() -> None:
    v = CANARY["reflect"]
    (r,) = _html(v, f"<p>{v}</p><script>x='{v}'</script>")["reflections"]
    assert r["ctx"] == "script"


@pytest.mark.parametrize("value", ["1", "12345678", "true", "en", "en-US", "asc", "2024-01-15", "abc", "3.14159",
                                   "null", "relevance"])
def test_short_or_common_values_never_reflect(value: str) -> None:
    assert "reflections" not in _html(value, f"<p>{value} {value}</p><script>{value}</script>")


def test_escaped_reflection_is_not_a_fact() -> None:
    v = "<b>ZqEscapedOnly</b>"
    assert "reflections" not in _html(v, "<p>&lt;b&gt;ZqEscapedOnly&lt;/b&gt;</p>")


def test_json_redirect_and_sensitive_responses_skip_reflection() -> None:
    v = f"<i>{CANARY['reflect']}</i>"
    assert "reflections" not in _html(v, json.dumps({"q": v}), mime="application/json")
    assert "reflections" not in _html(v, f"<p>{v}</p>", status=302)
    ex = exchange(url=f"https://{HOST}/s?password=<b>Secretvalue1</b>", mime="text/html",
                  body="<p><b>Secretvalue1</b></p>")
    assert "reflections" not in facts(ex)


# --- cookies -----------------------------------------------------------------------------------

def _cookies(*values: str, url: str = f"https://{HOST}/") -> list[dict]:
    return facts(exchange(url=url, resp_headers=tuple(("Set-Cookie", v) for v in values))).get("cookies", [])


def test_session_cookie_flags() -> None:
    (c,) = _cookies(f"sessionid={CANARY['session']}; Path=/; SameSite=None")
    assert c == {"name": "sessionid", "basis": "name", "httponly": False, "secure": False, "samesite": "none",
                 "https": True}
    (c,) = _cookies("PHPSESSID=abc; Secure; HttpOnly; SameSite=Lax")
    assert (c["httponly"], c["secure"], c["samesite"]) == (True, True, "lax")


def test_cookie_false_positive_controls() -> None:
    assert _cookies("theme=dark", "lang=en; Path=/") == []                       # not session-like
    assert _cookies("XSRF-TOKEN=abc123def456; Path=/") == []                     # CSRF cookies are script-readable
    assert _cookies("sessionid=; Max-Age=0", "sid=deleted; Expires=Thu, 01 Jan 1970 00:00:00 GMT") == []
    (c,) = _cookies("prefs=Zq9aB8cD7eF6gH5iJ4kL")                               # high-entropy value only
    assert c["basis"] == "value"


def test_multiple_set_cookie_in_one_header_value() -> None:
    assert {c["name"] for c in _cookies("sid=a1b2c3\nauth_token=x9y8z7; HttpOnly")} == {"sid", "auth_token"}


# --- JWT ---------------------------------------------------------------------------------------

def test_jwt_facts_are_structural() -> None:
    f = facts(exchange(req_headers=(("Authorization", f"Bearer {LONG_JWT}"),)))
    (j,) = f["jwt"]
    assert j == {"loc": "request_header:authorization", "alg": "HS256", "key_hints": ["jku"],
                 "kid_shape": "absent", "exp": True, "lifetime": 30 * 86400}
    _assert_value_free(f)


def test_jwt_kid_shapes_and_missing_exp() -> None:
    tok = jwt({"alg": "RS256", "kid": "../../keys/k1"}, {"sub": "x"})
    (j,) = facts(exchange(req_headers=(("Authorization", f"Bearer {tok}"),)))["jwt"]
    assert (j["kid_shape"], j["exp"], j["lifetime"]) == ("path", False, None)


# --- data exposure -----------------------------------------------------------------------------

@pytest.mark.parametrize(("text", "pattern"), [
    ("Traceback (most recent call last):\n  File x", "stack_trace:python"),
    ("java.lang.NullPointerException\n\tat com.acme.web.UserController.get(UserController.java:42)",
     "stack_trace:java"),
    ("You have an error in your SQL syntax; check the manual", "sql_error:mysql"),
    ("ORA-00933: SQL command not properly ended", "sql_error:oracle"),
    ("<title>Whitelabel Error Page</title>", "debug_page:spring"),
    ("goroutine 1 [running]:\nmain.main()", "stack_trace:go"),
    ("upstream 10.20.30.40 failed", "internal_ip:private"),
    ("http://169.254.169.254/latest/meta-data", "internal_ip:metadata"),
])
def test_exposure_patterns(text: str, pattern: str) -> None:
    f = facts(exchange(status=500, mime="text/plain", body=text))
    assert pattern in {e["pattern"] for e in f["exposure"]}
    assert text[5:20] not in json.dumps(f)


def test_exposure_false_positive_controls() -> None:
    assert "exposure" not in facts(exchange(mime="application/json", body=json.dumps(
        {"version": "1.2.3.4", "ip": "8.8.8.8", "password": "", "secret": None, "api_key": "********",
         "otp_secret": "[REDACTED]", "access_token": "abc"})))
    # JavaScript bundles are never scanned (they quote traces and IPs all the time)
    assert "exposure" not in facts(exchange(mime="application/javascript", body="Traceback (most recent call last)"))
    # an internal host naming its own range is expected
    assert "exposure" not in facts(exchange(url="https://10.0.0.5/x", mime="text/plain", body="peer 10.0.0.6"))


def test_sensitive_key_path_is_scrubbed() -> None:
    body = json.dumps({"users": {"48151623": {"password_hash": CANARY["hash_value"]}}})
    (e,) = facts(exchange(body=body))["exposure"]
    assert e["pattern"] == "sensitive_key:passwordhash" and CANARY["hash_value"] not in json.dumps(e)


# --- CSP / misc --------------------------------------------------------------------------------

@pytest.mark.parametrize(("policy", "issues"), [
    ("default-src 'self'", []),
    ("script-src 'self' 'unsafe-inline'", ["unsafe_inline"]),
    ("script-src 'self' 'unsafe-inline' 'nonce-abc'", []),
    ("script-src * 'unsafe-eval'", ["unsafe_eval", "wildcard_source"]),
    ("img-src *", ["no_script_directive"]),
    ("default-src https: data:", ["wildcard_source", "data_scheme"]),
])
def test_csp_issues(policy: str, issues: list[str]) -> None:
    assert csp_issues(policy) == issues


def test_bounded_request_values() -> None:
    q = "&".join(f"k{i}=v{i}" for i in range(500))
    assert len(request_values(exchange(url=f"https://{HOST}/x?{q}"))) == R.MAX_VALUES


def test_garbage_never_raises() -> None:
    ex = exchange(url=f"https://{HOST}/x?next=http://[::1", req_body="{not json", req_mime="application/json",
                  resp_headers=(("Set-Cookie", ";;=;"), ("Content-Security-Policy", ";;;")), mime="text/html",
                  body="<" * 1000)
    assert isinstance(facts(ex), dict)
