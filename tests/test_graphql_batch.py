"""GraphQL batch decomposition for HAR and Burp XML imports."""

import base64
import json
import logging
import shutil
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from trafficdiff.cli import EXIT_OK, app
from trafficdiff.graphql import MAX_BATCH_OPERATIONS, batch_operations, decompose_all, decompose_batch
from trafficdiff.importer import CapturedExchange
from trafficdiff.inventory import endpoint_key, graphql_operation

ROOT = Path(__file__).resolve().parent.parent
SECRET = "batch-synthetic-secret-value"
runner = CliRunner()


def _ex(body: Any, resp: Any, path: str = "/graphql", method: str = "POST", status: int = 200) -> CapturedExchange:
    return CapturedExchange(
        method=method, url=f"https://api.target.com{path}", host="api.target.com", path=path, query_keys=(),
        status_code=status, request_headers=(("Content-Type", "application/json"),),
        response_headers=(("Content-Type", "application/json"),), response_mime="application/json",
        response_body=resp if isinstance(resp, str) or resp is None else json.dumps(resp),
        request_body=body if isinstance(body, str) or body is None else json.dumps(body),
        request_mime="application/json",
    )


BATCH = [
    {"operationName": "GetUser", "query": "query GetUser { user { id } }"},
    {"query": "{ ping }"},
]


def _ops(parts: tuple[CapturedExchange, ...]) -> list[str | None]:
    return [graphql_operation(p.method, p.path, p.request_body) for p in parts]


# --- unit ------------------------------------------------------------------------------------

def test_batch_split_and_paired_by_index() -> None:
    parts = decompose_batch(_ex(BATCH, [{"data": {"user": {"id": 1}}}, {"data": {"ping": True}}]))
    assert _ops(parts) == ["GetUser", "<anonymous>"]
    assert [json.loads(p.response_body or "null") for p in parts] == [
        {"data": {"user": {"id": 1}}}, {"data": {"ping": True}}]
    assert [endpoint_key(p).path_template for p in parts] == ["/graphql::GetUser", "/graphql::<anonymous>"]
    assert all(p.status_code == 200 and p.response_headers for p in parts)


def test_unmatched_response_keeps_status_but_no_body(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="trafficdiff.graphql"):
        short = decompose_batch(_ex(BATCH, [{"data": {}}]))
        obj = decompose_batch(_ex(BATCH, {"errors": [{"message": "batching disabled"}]}, status=400))
        empty = decompose_batch(_ex(BATCH, None))
    for parts in (short, obj, empty):
        assert len(parts) == 2 and all(p.response_body is None for p in parts)
    assert obj[0].status_code == 400
    assert "without a matching JSON array response" in caplog.text


def test_single_object_request_unchanged() -> None:
    ex = _ex(BATCH[0], {"data": {"user": {"id": 1}}})
    assert decompose_batch(ex) == (ex,)
    assert endpoint_key(ex).path_template == "/graphql::GetUser"


@pytest.mark.parametrize("body", [
    "[]", "[1, 2]", '[{"operationName": "A"}, "x"]', "not json", '{"query": "{ a }"}',
    json.dumps([{"name": "x"}]),  # on /graphql but no operation keys
])
def test_not_a_batch(body: str) -> None:
    ex = _ex(body, [{"data": {}}])
    assert batch_operations(ex) is None and decompose_batch(ex) == (ex,)


def test_get_and_rest_bulk_bodies_are_not_batches() -> None:
    assert decompose_batch(_ex(BATCH, [{}, {}], method="GET"))[0].request_body == json.dumps(BATCH)
    bulk = _ex([{"query": "shoes"}, {"query": "boots"}], [{}, {}], path="/api/search/bulk")
    assert batch_operations(bulk) is None  # REST search terms are not GraphQL documents


def test_batch_outside_graphql_path_needs_graphql_documents() -> None:
    parts = decompose_batch(_ex(BATCH, [{"data": {}}, {"data": {}}], path="/api/gql"))
    assert _ops(parts) == ["GetUser", "<anonymous>"]


def test_persisted_query_batch() -> None:
    body = [{"operationName": "A", "extensions": {"persistedQuery": {"sha256Hash": "ab" * 32}}}, {"id": "q2"}]
    assert _ops(decompose_batch(_ex(body, [{}, {}]))) == ["A", "<anonymous>"]


def test_oversized_batch_left_whole() -> None:
    body = [{"query": "{ a }"}] * (MAX_BATCH_OPERATIONS + 1)
    ex = _ex(body, [{}] * (MAX_BATCH_OPERATIONS + 1))
    assert decompose_batch(ex) == (ex,)
    assert endpoint_key(ex).path_template == "/graphql::<anonymous>"  # legacy keying


def test_decompose_all_preserves_order() -> None:
    plain = _ex(None, {"ok": 1}, path="/api/x", method="GET")
    out = decompose_all([plain, _ex(BATCH, [{}, {}]), plain])
    assert [o.path for o in out] == ["/api/x", "/graphql", "/graphql", "/api/x"]


# --- end-to-end (HAR and Burp XML) ---------------------------------------------------------------

def _har_entry(body: Any, resp: Any) -> dict[str, Any]:
    return {
        "request": {"method": "POST", "url": "https://api.target.com/graphql",
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "postData": {"mimeType": "application/json", "text": json.dumps(body)}},
        "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "application/json"}],
                     "content": {"mimeType": "application/json", "text": json.dumps(resp)}},
    }


def _burp(path: Path, body: Any, resp: Any) -> None:
    req = (b"POST /graphql HTTP/1.1\r\nHost: api.target.com\r\nContent-Type: application/json\r\n\r\n"
           + json.dumps(body).encode())
    res = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + json.dumps(resp).encode()
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    item = (f"<item><url><![CDATA[https://api.target.com/graphql]]></url><method>POST</method>"
            f'<request base64="true"><![CDATA[{b64(req)}]]></request><status>200</status>'
            f'<response base64="true"><![CDATA[{b64(res)}]]></response></item>')
    path.write_bytes(f'<?xml version="1.0"?>\n<items burpVersion="t">{item}</items>\n'.encode())


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    shutil.copy(ROOT / "config.yaml", tmp_path / "config.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    return tmp_path


def test_cli_batch_from_har_and_burp(ws: Path) -> None:
    batch = [
        {"operationName": "GetUser", "query": "query GetUser { user { id } }", "variables": {"id": 1}},
        {"operationName": "Login", "query": "mutation Login { l }", "variables": {"password": SECRET}},
        {"query": "{ ping }"},
    ]
    resp = [{"data": {"user": {"id": 1, "role": "admin"}}}, {"data": {"l": True}}, {"data": {"ping": True}}]
    (ws / "a.har").write_text(json.dumps({"log": {"entries": [_har_entry(batch, resp)]}}))
    _burp(ws / "b.xml", batch[:1], [{"data": {"user": {"id": 2}}}])
    run = lambda *a: runner.invoke(app, list(a))  # noqa: E731
    assert run("init", "g").exit_code == EXIT_OK
    out = run("import", "a.har", "-p", "g", "-l", "A")
    assert out.exit_code == EXIT_OK and "3 records after GraphQL batch split" in out.output
    assert run("import", "b.xml", "-p", "g", "-l", "B").exit_code == EXIT_OK
    inv = run("inventory", "-p", "g").output
    for op in ("/graphql::GetUser", "/graphql::Login", "/graphql::<anonymous>"):
        assert op in inv
    m = json.loads(run("matrix", "-p", "g", "--a", "A", "--b", "B", "-f", "json").output)
    rows = {r["endpoint"]: r["observation"] for r in m["rows"]}
    assert rows["api.target.com/graphql::GetUser"] == "same_status_review"
    assert rows["api.target.com/graphql::Login"] == "role_a_only"
    d = run("diff", "-p", "g", "--a", "A", "--b", "B")
    assert "graphql::GetUser" in d.output
    conn = sqlite3.connect(ws / ".trafficdiff" / "trafficdiff.db")
    bodies = [r[0] for r in conn.execute("SELECT response_body FROM captures WHERE role_label='A' ORDER BY id")]
    assert json.loads(bodies[0]) == {"data": {"user": {"id": 1, "role": "admin"}}}
    hashes = {r[0] for r in conn.execute("SELECT concrete_resource_hash FROM captures WHERE role_label='A'")}
    assert len(hashes) == 3  # each operation is its own concrete resource
    conn.close()
    assert SECRET.encode() not in (ws / ".trafficdiff" / "trafficdiff.db").read_bytes()
