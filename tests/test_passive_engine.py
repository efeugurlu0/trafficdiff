"""v1.2 passive engine: detectors, confidence tiers, dedup, stable IDs, caps and FP suppression."""

from __future__ import annotations

import json

from passive_scenario import CANARY, HOST, LONG_JWT, exchange, jwt, row
from trafficdiff.passive import rules as R
from trafficdiff.passive.engine import PassiveSettings, passive_finding_id, passive_findings

EVIL = f"https://{CANARY['evil_host']}/{CANARY['redirect_path']}"


def _find(rows, settings=None):
    return list(passive_findings(rows, settings).findings)


def _types(rows, settings=None) -> dict[str, str]:
    return {f.finding_type: f.confidence for f in _find(rows, settings)}


def _redirect(i: int = 0, echo: bool = True):
    return exchange(url=f"https://{HOST}/login?next={EVIL}&i={i}", status=302, mime="text/html", body="",
                    resp_headers=(("Location", EVIL if echo else "/home"),))


# --- dedup, IDs, priority -------------------------------------------------------------------------

def test_fifty_requests_one_finding() -> None:
    rows = [row(_redirect(i), role="A" if i % 2 else "B") for i in range(50)]
    (f,) = _find(rows)
    assert f.finding_type == R.OPEN_REDIRECT and f.occurrence_count == 50 and f.roles == ("A", "B")
    assert f.finding_id == passive_finding_id(R.OPEN_REDIRECT, "GET", f"{HOST}/login", "query:next")
    assert len(f.capture_ids) == 5


def test_ids_are_stable_and_value_free() -> None:
    a = _find([row(_redirect(1))])[0]
    b = _find([row(_redirect(2)), row(_redirect(3))])[0]
    assert a.finding_id == b.finding_id and a.finding_id.startswith("ps_") and len(a.finding_id) == 19
    text = json.dumps(a.to_dict())
    assert all(v not in text for v in (*CANARY.values(), LONG_JWT))


def test_priority_is_capped_at_r2() -> None:
    f = _find([row(_redirect())])[0]
    assert (f.confidence, f.review_priority) == ("high", "R2")
    g = _find([row(_redirect(echo=False))])[0]
    assert (g.confidence, g.review_priority) == ("medium", "R3")


def test_per_type_cap_reports_omitted() -> None:
    rows = [row(exchange(url=f"https://{HOST}/p{i}?next={EVIL}", status=302, mime="text/html", body="",
                         resp_headers=(("Location", EVIL),))) for i in range(7)]
    res = passive_findings(rows, PassiveSettings(max_per_type=3))
    assert len(res.findings) == 3 and res.omitted_by_type == {R.OPEN_REDIRECT: 4}


# --- per-detector behaviour --------------------------------------------------------------------

def test_open_redirect_tiers() -> None:
    same = exchange(url=f"https://{HOST}/l?next=/home", status=302, mime="text/html", body="",
                    resp_headers=(("Location", "/home"),))
    assert _types([row(same)]) == {R.OPEN_REDIRECT: "medium"}            # relative path echoed
    noecho = exchange(url=f"https://{HOST}/l?next=/home", mime="text/html", body="<p>x</p>")
    assert _types([row(noecho)]) == {R.OPEN_REDIRECT: "low"}             # hidden by default


def test_url_param_reads_as_redirect_on_pages_and_ssrf_on_apis() -> None:
    page = exchange(url=f"https://{HOST}/r?url={EVIL}", status=302, mime="text/html", body="",
                    resp_headers=(("Location", EVIL),))
    api = exchange(url=f"https://{HOST}/api/preview?url={EVIL}", mime="application/json", body="{}")
    assert set(_types([row(page)])) == {R.OPEN_REDIRECT}
    assert _types([row(api)]) == {R.SSRF: "medium"}


def test_ssrf_tiers() -> None:
    body = json.dumps({"webhook_url": "https://hooks.example/x"})
    write = exchange("POST", f"https://{HOST}/api/hooks", req_body=body, req_mime="application/json")
    assert _types([row(write)]) == {R.SSRF: "high"}
    internal = exchange(url=f"https://{HOST}/api/fetch?image_url=http://10.1.1.1/a.png")
    assert _types([row(internal)]) == {R.SSRF: "high"}
    html = exchange(url=f"https://{HOST}/view?image_url=https://cdn.example/a.png", mime="text/html", body="<p/>")
    assert _types([row(html)]) == {R.SSRF: "low"}


def test_reflection_tiers_and_csp_context() -> None:
    def ex(q: str, body: str, csp: str | None = None):
        headers = (("Content-Security-Policy", csp),) if csp else ()
        return row(exchange(url=f"https://{HOST}/s?q={q}", mime="text/html", body=body, resp_headers=headers))
    v = CANARY["reflect"]
    (f,) = _find([ex(f"<b>{v}", f"<p><b>{v}</p>")])
    assert (f.finding_type, f.confidence) == (R.XSS_REFLECTION, "high") and "CSP: absent" in f.detail
    assert _types([ex(v, f"<script>x='{v}'</script>", "script-src 'self'")]) == {R.XSS_REFLECTION: "medium"}
    assert _types([ex(v, f"<p>{v}</p>")]) == {R.XSS_REFLECTION: "low"}
    assert _types([ex(f'"{v}', f'<p>"{v}</p>')]) == {R.XSS_REFLECTION: "low"}


def test_weak_csp_only_when_present_and_permissive() -> None:
    def ex(csp: str | None, status: int = 200):
        h = (("Content-Security-Policy", csp),) if csp else ()
        return row(exchange(url=f"https://{HOST}/p", status=status, mime="text/html", body="<p/>", resp_headers=h))
    assert _find([ex(None)]) == []                                     # missing CSP is never a finding by itself
    assert _find([ex("default-src 'self'")]) == []
    assert _find([ex("script-src 'unsafe-inline'", status=404)]) == []
    (f,) = _find([ex("script-src 'unsafe-inline'"), ex("script-src 'unsafe-inline'")])
    assert (f.finding_type, f.method, f.endpoint, f.confidence) == (R.WEAK_CSP, "*", HOST, "medium")


def test_cors_reuses_v03_checks_and_trusted_origins() -> None:
    def ex(origin: str, acao: str, creds: bool = True):
        h = [("Access-Control-Allow-Origin", acao)] + ([("Access-Control-Allow-Credentials", "true")] if creds else [])
        return row(exchange(url=f"https://{HOST}/api/me", req_headers=(("Origin", origin),), resp_headers=tuple(h)))
    assert _types([ex("https://evil.example", "https://evil.example")]) == {R.CORS_MISCONFIG: "high"}
    assert _types([ex("https://evil.example", "*")]) == {R.CORS_MISCONFIG: "medium"}
    assert _find([ex("https://www.target.com", "https://www.target.com")]) == []     # same site
    assert _find([ex("https://evil.example", "https://evil.example", creds=False)]) == []
    trusted = PassiveSettings(trusted_origins=frozenset({"https://partner.example"}))
    assert _find([ex("https://partner.example", "https://partner.example")], trusted) == []


def test_session_cookie_tiers() -> None:
    def ex(cookie: str):
        return row(exchange(resp_headers=(("Set-Cookie", cookie),)))
    (f,) = _find([ex("sessionid=abc123; Path=/")])
    assert (f.confidence, f.name) == ("high", "cookie:sessionid") and "missing_httponly" in f.detail
    assert _types([ex("sessionid=abc123; HttpOnly; Secure")]) == {R.SESSION_COOKIE: "low"}  # SameSite only
    assert _find([ex("sessionid=abc123; HttpOnly; Secure; SameSite=Lax")]) == []
    assert _types([ex("prefs=Zq9aB8cD7eF6gH5iJ4kL; HttpOnly")]) == {R.SESSION_COOKIE: "low"}  # value-only basis


def test_jwt_weakness_tiers_and_lifetime_setting() -> None:
    def ex(tok: str):
        return row(exchange(req_headers=(("Authorization", f"Bearer {tok}"),)))
    (f,) = _find([ex(LONG_JWT)])
    assert f.confidence == "high" and "hmac_with_key_header" in f.detail and "long_lifetime" in f.detail
    ok = jwt({"alg": "RS256", "kid": "k1"}, {"iat": 1, "exp": 3601})
    assert _find([ex(ok)]) == []
    assert _types([ex(jwt({"alg": "RS256"}, {"sub": "x"}))]) == {R.JWT_WEAKNESS: "medium"}  # missing exp
    month = jwt({"alg": "RS256"}, {"iat": 0, "exp": 30 * 86400})
    assert _find([ex(month)], PassiveSettings(jwt_max_lifetime=60 * 86400)) == []


def test_jwt_alg_none_from_stored_metadata_on_old_captures() -> None:
    old = row(exchange(), with_facts=False, jwt_metadata=({"location": "request_header:authorization",
                                                           "alg": "none", "kid_present": False, "claim_keys": []},))
    assert _types([old]) == {R.JWT_WEAKNESS: "high"}


def test_data_exposure_tiers() -> None:
    trace = "Traceback (most recent call last):\n File x"
    assert _types([row(exchange(status=500, mime="text/plain", body=trace))]) == {R.DATA_EXPOSURE: "high"}
    # the same text on a 2xx HTML page (docs, blog) is downgraded
    assert _types([row(exchange(mime="text/html", body=f"<pre>{trace}</pre>"))]) == {R.DATA_EXPOSURE: "medium"}
    assert _types([row(exchange(status=500, mime="text/plain", body="via 10.2.3.4"))]) == {R.DATA_EXPOSURE: "medium"}


def test_mass_assignment_write_body_and_writable_family() -> None:
    write = row(exchange("PATCH", f"https://{HOST}/api/users/7"), key_paths=("$.display_name", "$.is_admin"))
    (f,) = _find([write])
    assert (f.finding_type, f.confidence, f.name) == (R.MASS_ASSIGNMENT, "high", "field:isadmin")
    read = row(exchange("GET", f"https://{HOST}/api/users/7", body=json.dumps({"id": 7, "role": "member"})))
    patch = row(exchange("PATCH", f"https://{HOST}/api/users/7"), key_paths=("$.display_name",))
    assert _types([read, patch]) == {R.MASS_ASSIGNMENT: "medium"}
    assert _find([read]) == []    # read-only family: nothing to assign


def test_ignore_params_setting() -> None:
    s = PassiveSettings(ignore_params=frozenset({"next"}))
    assert _find([row(_redirect())], s) == []


def test_replay_rows_and_old_rows() -> None:
    assert _find([row(_redirect(), origin="replay")]) == []
    res = passive_findings([row(_redirect(), with_facts=False)])
    assert res.findings == () and res.captures_without_facts == 1


def test_never_a_verdict() -> None:
    from trafficdiff.passive import engine
    words = " ".join([engine.NOTE, *engine.VERIFY_HINTS.values()]).lower()
    assert "vulnerable" not in words and "confirmed" not in words
