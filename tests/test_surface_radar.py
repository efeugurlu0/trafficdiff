"""v1.3 attack-surface radar: value-free surface facts and the five sink detectors (offline)."""

from __future__ import annotations

import json

import pytest

from passive_scenario import HOST, exchange, facts, row
from trafficdiff.passive import rules as R
from trafficdiff.passive.engine import PassiveSettings, passive_findings

FILENAME = "Jane-Canary-Passport-8675309.svg"
SECRET_URL = "https://internal-canary.target.test/zq13-render-canary"
UNAUTH = PassiveSettings(unauth_roles=frozenset({"anon", "unauth"}))


def found(rows, settings=None) -> dict[tuple[str, str], str]:
    return {(f.finding_type, f.name): f.confidence for f in passive_findings(rows, settings).findings}


def multipart(field: str, filename: str, ctype: str, url: str = f"https://{HOST}/api/v1/avatar") -> object:
    b = "----td13boundary"
    body = (f"--{b}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n"
            f"--{b}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\n"
            f"Content-Type: {ctype}\r\n\r\n<svg onload=x>\r\n--{b}--\r\n")
    return exchange("POST", url, 201, req_body=body, req_mime=f"multipart/form-data; boundary={b}")


# --- uploads / import / export -----------------------------------------------------------------------

def test_risky_upload_is_high_and_names_no_file() -> None:
    ex = multipart("avatar", FILENAME, "image/svg+xml")
    f = facts(ex)
    assert f["uploads"] == [{"field": "avatar", "ext": "svg", "ctype": "svg"}]
    assert FILENAME not in json.dumps(f) and "Jane" not in json.dumps(f)
    got = found([row(ex)])
    assert got[(R.UPLOAD_SINK, "upload:avatar")] == "high"
    assert got[(R.XXE_SURFACE, "upload:svg")] == "high"


def test_plain_image_upload_is_medium() -> None:
    assert found([row(multipart("photo", "me.png", "image/png"))]) == {(R.UPLOAD_SINK, "upload:photo"): "medium"}


def test_file_params_traversal_path_and_filename() -> None:
    ex = exchange(url=f"https://{HOST}/api/download?file=../../etc/passwd&template=invoice.html&dir=a/b")
    f = facts(ex)
    assert f["file_params"] == [{"loc": "query", "name": "dir", "kind": "path"},
                                {"loc": "query", "name": "file", "kind": "traversal"},
                                {"loc": "query", "name": "template", "kind": "filename"}]
    assert "passwd" not in json.dumps(f)
    got = found([row(ex)])
    assert got[(R.UPLOAD_SINK, "query:file")] == "high" and got[(R.UPLOAD_SINK, "query:template")] == "medium"


def test_import_export_routes() -> None:
    write = exchange("POST", f"https://{HOST}/api/v1/bulkImport", 202, req_body='{"rows": 3}',
                     req_mime="application/json")
    read = exchange(url=f"https://{HOST}/api/v1/reports/export")
    got = found([row(write), row(read)], None)
    assert got[(R.UPLOAD_SINK, "route:bulk")] == "medium"
    assert passive_findings([row(read)]).findings[0].confidence == "low"


@pytest.mark.parametrize("url", [f"https://{HOST}/api/important", f"https://{HOST}/api/profile",
                                 f"https://{HOST}/api/v1/transport"])
def test_route_words_match_whole_tokens_only(url: str) -> None:
    assert found([row(exchange("PUT", url, 200, req_body='{"a":1}', req_mime="application/json"))]) == {}


# --- XML / XXE ---------------------------------------------------------------------------------------

def test_xml_request_bodies() -> None:
    xml = exchange("POST", f"https://{HOST}/api/import/orders", 200, req_mime="application/xml",
                   req_body='<?xml version="1.0"?><!DOCTYPE o [<!ENTITY x "y">]><order><id>8675309</id></order>')
    soap = exchange("POST", f"https://{HOST}/Service.svc", 200, req_mime="text/xml",
                    req_body='<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body/>'
                             '</soap:Envelope>')
    assert facts(xml)["xml"] == {"body": "xml", "doctype": True, "entity": True}
    got = found([row(xml), row(soap)])
    assert got[(R.XXE_SURFACE, "request_body:xml")] == "high"
    assert got[(R.XXE_SURFACE, "request_body:soap")] == "high"
    assert "8675309" not in json.dumps(facts(xml))


def test_json_api_is_not_xml_and_wsdl_is_medium() -> None:
    js = exchange("POST", f"https://{HOST}/api/orders", 200, req_body='{"note":"<b>x</b>"}',
                  req_mime="application/json")
    assert "xml" not in facts(js)
    wsdl = exchange(url=f"https://{HOST}/Service.svc?wsdl", mime="text/xml",
                    body='<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"/>')
    assert found([row(wsdl)])[(R.XXE_SURFACE, "wsdl")] == "medium"


# --- OAuth / SSO -------------------------------------------------------------------------------------

AUTH = f"https://{HOST}/oauth/authorize?client_id=web&response_type=code&redirect_uri=https%3A%2F%2F{HOST}%2Fcb"


def test_missing_state_is_high_and_pkce_low() -> None:
    got = found([row(exchange(url=AUTH, status=302, mime="text/html", body=""))], None)
    assert got[(R.OAUTH_SURFACE, "missing_state")] == "high"
    ok = found([row(exchange(url=AUTH + "&state=zz&code_challenge=c", status=302, mime="text/html", body=""))])
    assert {k: v for k, v in ok.items() if k[0] == R.OAUTH_SURFACE} == {(R.OAUTH_SURFACE, "oauth_endpoint"): "low"}


def test_implicit_http_redirect_and_saml() -> None:
    implicit = exchange(url=AUTH.replace("code", "token").replace("https%3A", "http%3A") + "&state=s", status=302,
                        mime="text/html", body="")
    saml = exchange("POST", f"https://{HOST}/saml/acs", 302, mime="text/html", body="",
                    req_body="SAMLResponse=PHNhbWw%2BY2FuYXJ5PC9zYW1sPg%3D%3D&RelayState=%2Fhome",
                    req_mime="application/x-www-form-urlencoded")
    got = found([row(implicit), row(saml)])
    assert got[(R.OAUTH_SURFACE, "implicit_flow")] == "medium"
    assert got[(R.OAUTH_SURFACE, "redirect_uri_http")] == "high"
    assert got[(R.OAUTH_SURFACE, "saml_endpoint")] == "medium"
    assert "PHNhbWw" not in json.dumps(facts(saml))


def test_oauth_works_on_pre_v13_rows_from_query_keys() -> None:
    r = row(exchange(url=AUTH, status=302, mime="text/html", body=""), with_facts=False)
    assert found([r])[(R.OAUTH_SURFACE, "missing_state")] == "high"


# --- GraphQL -----------------------------------------------------------------------------------------

def _gql(query: str, resp: dict, role: str = "A", status: int = 200):
    ex = exchange("POST", f"https://{HOST}/graphql", status, req_body=json.dumps({"query": query}),
                  req_mime="application/json", body=json.dumps(resp))
    return row(ex, role=role)


def test_introspection_and_suggestions() -> None:
    intro = _gql("query IntrospectionQuery { __schema { types { name } } }", {"data": {"__schema": {"types": []}}})
    sugg = _gql("query Q { usr { id } }", {"errors": [{"message": "Cannot query field usr. Did you mean user?"}]})
    got = found([intro, sugg])
    assert got[(R.GRAPHQL_SURFACE, "introspection_enabled")] == "high"
    assert got[(R.GRAPHQL_SURFACE, "field_suggestions")] == "medium"


def test_unauthenticated_mutation_is_high_only_for_unauth_roles() -> None:
    q = "mutation PromoteUser($id: ID!) { promote(id: $id) { ok } }"
    anon = _gql(q, {"data": {"promote": {"ok": True}}}, role="anon")
    member = _gql(q, {"data": {"promote": {"ok": True}}}, role="member")
    denied = _gql(q, {"errors": [{"message": "forbidden"}]}, role="anon")
    assert found([anon], UNAUTH)[(R.GRAPHQL_SURFACE, "unauthenticated_mutation")] == "high"
    assert (R.GRAPHQL_SURFACE, "unauthenticated_mutation") not in found([member, denied], UNAUTH)


# --- renderer / SSRF sinks ------------------------------------------------------------------------------

def test_renderer_with_url_param_on_write_is_high_and_value_free() -> None:
    ex = exchange("POST", f"https://{HOST}/api/v1/pdf/generate", 200, req_mime="application/json",
                  req_body=json.dumps({"page": SECRET_URL, "title": "x"}))
    f = facts(ex)
    assert f["url_params"] == [{"loc": "json", "name": "page", "kind": "abs_url", "rel": "cross_site"}]
    assert SECRET_URL not in json.dumps(f) and "internal-canary" not in json.dumps(f)
    assert found([row(ex)])[(R.RENDERER_SINK, "json:page")] == "high"


def test_renderer_html_param_and_no_duplicate_with_ssrf_candidate() -> None:
    html = exchange("POST", f"https://{HOST}/api/invoices/render", 200, req_mime="application/json",
                    req_body=json.dumps({"body_html": "<h1>Invoice</h1>"}))
    assert found([row(html)])[(R.RENDERER_SINK, "json:body_html")] == "medium"
    fetch = exchange("POST", f"https://{HOST}/api/preview", 200, req_mime="application/json",
                     req_body=json.dumps({"url": "http://10.0.0.5/x"}))
    got = found([row(fetch)])
    assert got == {(R.SSRF, "json:url"): "high"}  # the renderer sink does not repeat a v1.2 finding


def test_surface_dedup_and_category() -> None:
    rows = [row(multipart("avatar", f"a{i}.svg", "image/svg+xml")) for i in range(30)]
    res = passive_findings(rows)
    up = [f for f in res.findings if f.finding_type == R.UPLOAD_SINK]
    assert len(up) == 1 and up[0].occurrence_count == 30 and up[0].category == "surface"
    assert up[0].review_priority == "R2"
