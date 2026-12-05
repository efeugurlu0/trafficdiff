"""v1.0 units: endpoint tags, verification templates, triage notes, briefing helpers, selection."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from trafficdiff.briefing import safe_json_path, shape
from trafficdiff.config import load_config
from trafficdiff.findings import Finding, SelectionError, parse_priorities, parse_refs, parse_signal_types, select
from trafficdiff.redactor import Redactor
from trafficdiff.tags import endpoint_tags
from trafficdiff.templates import (
    TEMPLATE_UNAVAILABLE,
    TemplateInput,
    body_skeleton,
    build_templates,
    role_placeholder,
    safe_path,
)
from trafficdiff.triage import plan, redact_note

ROOT = Path(__file__).resolve().parent.parent
REDACTOR = Redactor(load_config(ROOT / "config.yaml").redaction)


# --- tags -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("endpoint,op,tags", [
    ("api.t.com/api/auth/login", None, ("auth",)),
    ("api.t.com/sign-in", None, ("auth",)),
    ("api.t.com/oauth2/token", None, ("auth",)),
    ("api.t.com/api/v1/admin/users/{id}", None, ("admin", "user_profile")),
    ("api.t.com/api/billing/invoices/{id}", None, ("billing",)),
    ("api.t.com/api/reports/{id}/export.csv", None, ("export",)),
    ("api.t.com/api/files/upload", None, ("upload",)),
    ("api.t.com/graphql::GetUserProfile", None, ("graphql", "user_profile")),
    ("/graphql", "UpdatePaymentMethod", ("billing", "graphql")),
    ("api.t.com/api/me", None, ("user_profile",)),
    ("api.t.com/api/items", None, ()),
    ("admin.t.com/api/items", None, ()),                  # the host is never tagged
    ("api.t.com/api/authors/{id}", None, ()),             # whole words only
    ("api.t.com/api/userAccounts/{id}", None, ("user_profile",)),
])
def test_endpoint_tags(endpoint: str, op: str | None, tags: tuple[str, ...]) -> None:
    assert endpoint_tags(endpoint, op) == tags


# --- templates ------------------------------------------------------------------------------------

def _inp(**kw: object) -> TemplateInput:
    base: dict[str, object] = {"method": "GET", "url": "https://api.t.com/api/users/{id}",
                               "path_template": "/api/users/{id}"}
    base.update(kw)
    return TemplateInput(**base)  # type: ignore[arg-type]


def test_role_placeholders() -> None:
    assert role_placeholder("B", "COOKIE") == "<ROLE_B_COOKIE>"
    assert role_placeholder("org admin!", "AUTH") == "<ROLE_ORG_ADMIN_AUTH>"
    assert role_placeholder("", "AUTH") == "<ROLE_X_AUTH>"


def test_paths_never_carry_values() -> None:
    assert safe_path("/api/users/12345/orders/7d444840-9dc0-41d2-8f3b-2a3b5c6d7e8f") == \
        "/api/users/<RESOURCE_ID>/orders/<RESOURCE_ID>"
    assert safe_path("/reset/Zx9QwErTyUiOpAsDfGhJkL1234") == "/reset/<VALUE>"
    assert safe_path("/a/b'c/d") == "/a/<VALUE>/d"
    assert safe_path("/files/report-2026-12-05.pdf") == "/files/<VALUE>"
    assert safe_path("/api/v1/users") == "/api/v1/users"


def test_curl_and_http_templates() -> None:
    t = build_templates(_inp(query_keys=("page", "token"), credential_headers=("Cookie", "Authorization",
                                                                                "X-API-Key")), REDACTOR)
    assert t.curl.startswith("curl -sS -X GET 'https://api.t.com/api/users/<RESOURCE_ID>?page=<VALUE>&token=<VALUE>'")
    for line in ("Cookie: <ROLE_B_COOKIE>", "Authorization: <ROLE_B_AUTH>", "X-API-Key: <ROLE_B_API_KEY>"):
        assert line in t.curl and line in t.http
    assert t.http.startswith("GET /api/users/<RESOURCE_ID>?page=<VALUE>&token=<VALUE> HTTP/1.1\nHost: api.t.com\n")
    assert t.to_dict()["note"].startswith("Display-only")


def test_unauthenticated_role_gets_no_credentials() -> None:
    t = build_templates(_inp(role="unauth", unauthenticated=True, credential_headers=("Cookie",)), REDACTOR)
    assert "Cookie" not in t.curl and "ROLE_" not in t.http


def test_body_skeleton_from_key_paths() -> None:
    body = body_skeleton(["$.user.name", "$.items[].sku", "$.tags[]", "$.12345", "$.a@b", "$.password"])
    assert json.loads(body or "") == {"<KEY>": "<VALUE>", "items": [{"sku": "<VALUE>"}], "password": "<VALUE>",
                                      "tags": ["<VALUE>"], "user": {"name": "<VALUE>"}}
    gql = json.loads(body_skeleton(["$.variables.id", "$.query"], "GetUser") or "")
    assert gql == {"operationName": "GetUser", "query": "<GRAPHQL_QUERY>", "variables": {"id": "<VALUE>"}}
    assert body_skeleton([]) is None


def test_post_template_has_body_and_bare_media_type() -> None:
    t = build_templates(_inp(method="PATCH", request_key_paths=("$.name",),
                             content_type="application/json; charset=utf-8; boundary=x"), REDACTOR)
    assert "Content-Type: application/json" in t.http and "charset" not in t.http
    assert t.http.endswith('\n\n{"name":"<VALUE>"}') and "--data-raw '{\"name\":\"<VALUE>\"}'" in t.curl


def test_safety_check_fails_closed() -> None:
    assert build_templates(_inp(forbidden=("api.t.com",)), REDACTOR).curl == TEMPLATE_UNAVAILABLE
    t = build_templates(_inp(url="https://user:pw@evil host/x"), REDACTOR)
    assert "<HOST>" in t.curl and "pw" not in t.curl
    t = build_templates(_inp(url="https://alice@example.test/"), REDACTOR)
    assert "alice" not in t.curl


def test_templates_module_never_executes_anything() -> None:
    for mod in ("templates.py", "briefing.py", "findings.py", "triage.py", "tags.py"):
        tree = ast.parse((ROOT / "src" / "trafficdiff" / mod).read_text(encoding="utf-8"))
        names = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import | ast.ImportFrom) for a in n.names}
        mods = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        assert not ({"subprocess", "socket", "os", "urllib.request", "http.client"} & (names | mods)), mod


# --- triage notes -----------------------------------------------------------------------------

@pytest.mark.parametrize("secret", [
    "token=Zq9SecretValue123", "Authorization: Bearer abc.def.ghi-SecretTok3n", "password: hunter2xyz",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl", "alice@example.test",
    "7d444840-9dc0-41d2-8f3b-2a3b5c6d7e8f", "deadbeefcafebabe0123", "sk_live_4eC39HqLyjWDarjtT1zdp7dc",
])
def test_notes_are_redacted(secret: str) -> None:
    out = redact_note(f"checked: {secret} ok", REDACTOR)
    leftover = secret.split("=")[-1].split(": ")[-1].split()[-1]
    assert leftover not in out and out.startswith("checked:")


def test_note_keeps_finding_refs_and_is_capped() -> None:
    assert redact_note("dup of df_0123456789abcdef", REDACTOR) == "dup of df_0123456789abcdef"
    assert len(redact_note("x " * 600, REDACTOR)) <= 500
    assert "\x1b" not in redact_note("a\x1b[31mred", REDACTOR)


# --- selection ------------------------------------------------------------------------------------

def _f(fid: str, prio: str, endpoint: str, signals: tuple[str, ...], reviewed: bool = False,
       note: str | None = None) -> Finding:
    return Finding(finding_id=fid, kind="diff", review_priority=prio, method="GET", endpoint=endpoint,
                   baseline_role="A", compared_role="B", classification="structural_anomaly", confidence="high",
                   signal_types=signals, diff_paths=(), baseline_status=200, compared_status=200, occurrence_count=1,
                   reviewed=reviewed, reviewed_at=None, note=note, tags=())


FS = [_f("df_" + "1" * 16, "R0", "h.com/api/users/{id}", ("key_presence",)),
      _f("df_" + "2" * 16, "R3", "h.com/api/items", ("value_changed",), reviewed=True, note="n"),
      _f("df_" + "3" * 16, "R3", "h.com/api/admin/x", ("status_code", "value_changed"))]


def test_select_is_an_and_of_filters() -> None:
    ids = lambda fs: [f.finding_id[3] for f in fs]  # noqa: E731
    assert ids(select(FS, priorities=("R3",))) == ["2", "3"]
    assert ids(select(FS, priorities=("R3",), signal_types=("status_code",))) == ["3"]
    assert ids(select(FS, endpoint="/api/users/{id}")) == ["1"]
    assert ids(select(FS, endpoint="*/admin/*")) == ["3"]
    assert ids(select(FS, endpoint="GET h.com/api/items")) == ["2"]
    assert ids(select(FS, ids=["df_" + "3" * 16], priorities=("R0",))) == []
    assert ids(select(FS, unreviewed_only=True)) == ["1", "3"]


def test_triage_plan_is_idempotent() -> None:
    p = plan(FS, None)
    assert (len(p.newly_reviewed), len(p.note_updated), len(p.unchanged)) == (2, 0, 1)
    p = plan(FS, "n")
    assert p.unchanged == ("df_" + "2" * 16,)
    p = plan(FS, "other")
    assert p.note_updated == ("df_" + "2" * 16,) and p.changed == 3


def test_parsers() -> None:
    assert parse_priorities("r0, R1,R1") == ("R0", "R1") and parse_priorities(None) is None
    assert parse_signal_types("key_presence,soft_404") == ("key_presence", "soft_404")
    assert parse_refs(["0123456789abcdef", "df_0123456789abcdef"]) == ("df_0123456789abcdef",)
    for bad in (lambda: parse_priorities("R5"), lambda: parse_priorities(","), lambda: parse_signal_types("x"),
                lambda: parse_refs(["df_1"])):
        with pytest.raises(SelectionError):
            bad()


# --- briefing helpers -----------------------------------------------------------------------------

def test_shape_replaces_every_value() -> None:
    body = {"id": 48151623, "email": "a@b.test", "4711": {"x": True}, "list": [{"n": None}], "e": [],
            "s": "secret"}
    assert shape(body) == {"<KEY>": {"x": "boolean"}, "e": [], "email": "string", "id": "number",
                           "list": [{"n": "null"}], "s": "string"}
    deep: object = 1
    for _ in range(20):
        deep = {"k": deep}
    assert "..." in json.dumps(shape(deep))
    wide = shape({f"k{i}": i for i in range(100)})
    assert len(wide) == 31 and wide["..."] == "+70 keys"


def test_safe_json_path() -> None:
    assert safe_json_path("$.users.48151623.email") == "$.users.{id}.email"
    assert safe_json_path("$.by_mail.a@b.test") == "$.by_mail.{id}"
    assert safe_json_path("$.orders[].total") == "$.orders[].total"
