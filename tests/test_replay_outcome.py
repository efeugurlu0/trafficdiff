"""v0.4 neutral response observations, baseline comparison and replay review priority."""

from __future__ import annotations

import pytest

from trafficdiff.replay.outcome import NOTE, classify, compare_status, compare_structure, review_priority

JSON = (("Content-Type", "application/json"),)
HTML = (("Content-Type", "text/html; charset=utf-8"),)
UNAUTH = ["unauth", "anonymous"]


@pytest.mark.parametrize("status,headers,body,baseline,expected", [
    (302, (("Location", "/login?next=/api"),), "", "", "login_page"),
    (302, (("Location", "https://sso.target.com/oauth2/authorize"),), "", "", "login_page"),
    (200, HTML, '<html><form action="/session"><input type="password" name="p"></form></html>', "", "login_page"),
    (200, HTML, "<html><title>Page Not Found</title></html>", "", "soft_404"),
    (200, (("Content-Type", "text/plain"),), "404 - not found", "", "soft_404"),
    (200, HTML, '<!doctype html><div id="root"></div><script src=app.js>', "", "spa_fallback"),
    (200, HTML, "<html><body>hello</body></html>", "application/json", "spa_fallback"),
    (200, JSON, '{"id": 1, "email": "x"}', "application/json", "json_resource_response"),
    (200, JSON, "[1, 2]", "", "json_resource_response"),
    (200, JSON, "{}", "", "other"),
    (500, HTML, "<html>oops</html>", "", "generic_error_page"),
    (403, HTML, "<html><title>Forbidden</title></html>", "", "generic_error_page"),
    (200, HTML, "<html><title>Something went wrong</title></html>", "", "generic_error_page"),
    (403, JSON, '{"error": "denied"}', "", "other"),
    (204, (), None, "", "other"),
])
def test_classify(status: int, headers, body, baseline: str, expected: str) -> None:  # noqa: ANN001
    assert classify(status, headers, body, baseline) == expected


def test_structure_and_status_comparison() -> None:
    assert compare_structure('{"a": 1, "b": [{"c": 2}]}', '{"a": 9, "b": [{"c": 3}]}') == "same"
    assert compare_structure('{"a": 1}', '{"a": 1, "email": "x"}') == "diverged"
    assert compare_structure("<html>", '{"a": 1}') == "-"
    assert compare_status(200, 403) == "access_diverged"
    assert compare_status(200, 200) == "same_status_review"
    assert compare_status(200, 500) == "status_diverged"
    assert compare_status(200, None) == "role_a_only"


def test_review_priority_is_ordering_only() -> None:
    assert review_priority("unauth", UNAUTH, 200, "json_resource_response", "same_status_review", "same") == "R0"
    assert review_priority("member", UNAUTH, 200, "json_resource_response", "same_status_review", "same") == "R1"
    assert review_priority("member", UNAUTH, 200, "json_resource_response", "same_status_review", "diverged") == "R2"
    assert review_priority("unauth", UNAUTH, 200, "login_page", "same_status_review", "-") == "R3"
    assert review_priority("unauth", UNAUTH, 403, "other", "access_diverged", "-") == "R3"
    assert review_priority("unauth", UNAUTH, None, "other", "-", "-") == "R3"


def test_note_is_neutral() -> None:
    low = NOTE.lower()
    assert "not vulnerability verdicts" in low and "confirmed" not in low and "authorized" in low
