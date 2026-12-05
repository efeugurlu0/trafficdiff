"""GraphQL operation-aware endpoint keying across inventory, diff, matrix and export."""

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from trafficdiff.cli import EXIT_OK, app
from trafficdiff.differ import diff_roles
from trafficdiff.importer import CapturedExchange
from trafficdiff.inventory import (
    GRAPHQL_ANONYMOUS,
    build_inventory,
    endpoint_key,
    first_operation_name,
    graphql_operation,
)
from trafficdiff.matrix import build_matrix

ROOT = Path(__file__).resolve().parent.parent
runner = CliRunner()


def _gql(body: Any, resp: Any, status: int = 200, path: str = "/graphql") -> CapturedExchange:
    return CapturedExchange(
        method="POST", url=f"https://api.target.com{path}", host="api.target.com", path=path, query_keys=(),
        status_code=status, request_headers=(), response_headers=(), response_mime="application/json",
        response_body=json.dumps(resp), request_body=json.dumps(body) if not isinstance(body, str) else body,
        request_mime="application/json",
    )


# --- operation name derivation -------------------------------------------------------------

def test_explicit_operation_name_wins() -> None:
    body = json.dumps({"operationName": "GetBilling", "query": "query Other { a }"})
    assert graphql_operation("POST", "/graphql", body) == "GetBilling"


def test_operation_name_parsed_from_query() -> None:
    body = json.dumps({"query": "# query Commented\nquery GetInvoices($id: ID!) { invoices(id: $id) { id } }"})
    assert graphql_operation("POST", "/api/graphql", body) == "GetInvoices"
    assert first_operation_name("fragment F on U { query x }\nmutation UpdateUser { u }") == "UpdateUser"
    assert first_operation_name('{ search(q: "query Fake") { id } }') is None
    assert first_operation_name('"""query Doc""" subscription OnEvent { e }') == "OnEvent"


@pytest.mark.parametrize("body", [
    json.dumps({"query": "{ me { id } }"}),
    json.dumps({"query": "query { me { id } }", "operationName": None}),
    json.dumps({"query": "{ me { id } }", "operationName": "bad name!"}),
    json.dumps([{"query": "query A { a }"}]),  # batched array: not a single named operation
    "not json",
    None,
])
def test_anonymous_fallback_on_graphql_path(body: str | None) -> None:
    assert graphql_operation("POST", "/graphql", body) == GRAPHQL_ANONYMOUS


def test_non_graphql_requests_untouched() -> None:
    assert graphql_operation("GET", "/graphql", None) is None
    assert graphql_operation("POST", "/api/search", json.dumps({"query": "red shoes"})) is None
    assert graphql_operation("POST", "/api/users", json.dumps({"name": "x"})) is None
    # GraphQL-shaped query on a non-/graphql path is still recognized
    assert graphql_operation("POST", "/api", json.dumps({"query": "mutation Pay { pay }"})) == "Pay"


def test_endpoint_key_uses_operation() -> None:
    k = endpoint_key(_gql({"operationName": "GetBilling", "query": "query GetBilling { b }"}, {}))
    assert (k.method, k.path_template) == ("POST", "/graphql::GetBilling")
    stored = _gql("{}", {}).model_copy(update={"request_body": None, "graphql_operation": "Stored"})
    assert endpoint_key(stored).path_template == "/graphql::Stored"


def test_inventory_groups_operations_separately() -> None:
    items = [
        _gql({"operationName": "GetBilling", "query": "query GetBilling { b }"}, {}),
        _gql({"operationName": "GetBilling", "query": "query GetBilling { b }"}, {}),
        _gql({"query": "query GetUser { u }"}, {}),
        _gql({"query": "{ me }"}, {}),
    ]
    inv = {s.key.path_template: s.hit_count for s in build_inventory(items)}
    assert inv == {"/graphql::GetBilling": 2, "/graphql::GetUser": 1, "/graphql::<anonymous>": 1}


def test_role_a_vs_role_b_graphql_diff_per_operation() -> None:
    a = [
        _gql({"operationName": "GetBilling", "query": "query GetBilling { b }"},
             {"data": {"billing": {"amount": 1, "card": {"last4": "1111"}}}}),
        _gql({"operationName": "GetUser", "query": "query GetUser { u }"}, {"data": {"user": {"id": 1}}}),
    ]
    b = [
        _gql({"operationName": "GetBilling", "query": "query GetBilling { b }"},
             {"data": {"billing": {"amount": 2}}}),
        _gql({"operationName": "GetUser", "query": "query GetUser { u }"}, {"data": {"user": {"id": 2}}}),
    ]
    diffs = {d.key.path_template: d for d in diff_roles(a, b)}
    billing = diffs["/graphql::GetBilling"]
    assert billing.classification == "structural_anomaly"
    assert "$.data.billing.card" in billing.diff_paths
    assert diffs["/graphql::GetUser"].classification == "informational_observation"  # value only
    rows = {r.endpoint: r for r in build_matrix(a, b, "A", "B").rows}
    assert set(rows) == {"api.target.com/graphql::GetBilling", "api.target.com/graphql::GetUser"}


def test_operation_only_in_one_role() -> None:
    a = [_gql({"operationName": "AdminStats", "query": "query AdminStats { s }"}, {"data": {}})]
    b = [_gql({"operationName": "GetUser", "query": "query GetUser { u }"}, {"data": {}})]
    kinds = {d.key.path_template: d.anomaly_types for d in diff_roles(a, b)}
    assert kinds == {"/graphql::AdminStats": ("endpoint_only_in_a",), "/graphql::GetUser": ("endpoint_only_in_b",)}


# --- end-to-end through SQLite ------------------------------------------------------------------

def _entry(op: str | None, query: str, resp: Any, status: int = 200) -> dict[str, Any]:
    body: dict[str, Any] = {"query": query, "variables": {"apiKey": "gql-synthetic-key"}}
    if op:
        body["operationName"] = op
    return {
        "request": {"method": "POST", "url": "https://api.target.com/graphql",
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "postData": {"mimeType": "application/json", "text": json.dumps(body)}},
        "response": {"status": status, "headers": [{"name": "Content-Type", "value": "application/json"}],
                     "content": {"mimeType": "application/json", "text": json.dumps(resp)}},
    }


def test_cli_end_to_end_graphql(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    shutil.copy(ROOT / "config.yaml", tmp_path / "config.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    har = lambda entries: {"log": {"version": "1.2", "entries": entries}}  # noqa: E731
    (tmp_path / "a.har").write_text(json.dumps(har([
        _entry("GetBilling", "query GetBilling { billing { amount } }",
               {"data": {"billing": {"amount": 1, "iban": "x"}}}),
        _entry(None, "query GetUser { user { id } }", {"data": {"user": {"id": 1}}}),
        _entry(None, "{ ping }", {"data": {"ping": True}}),
    ])))
    (tmp_path / "b.har").write_text(json.dumps(har([
        _entry("GetBilling", "query GetBilling { billing { amount } }", {"errors": [{"message": "denied"}]}, 403),
        _entry(None, "query GetUser { user { id } }", {"data": {"user": {"id": 2}}}),
    ])))
    run = lambda *a: runner.invoke(app, list(a))  # noqa: E731
    assert run("init", "g").exit_code == EXIT_OK
    assert run("import", "a.har", "-p", "g", "-l", "A").exit_code == EXIT_OK
    assert run("import", "b.har", "-p", "g", "-l", "B").exit_code == EXIT_OK
    inv = run("inventory", "-p", "g").output
    for op in ("graphql::GetBilling", "graphql::GetUser", "graphql::<anonymous>"):
        assert op in inv
    assert "3 endpoints" in inv
    d = run("diff", "-p", "g", "--a", "A", "--b", "B")
    assert d.exit_code == EXIT_OK and "POST api.target.com/graphql::GetBilling" in d.output
    m = run("matrix", "-p", "g", "--a", "A", "--b", "B", "-f", "json")
    rows = {r["endpoint"]: r["observation"] for r in json.loads(m.output)["rows"]}
    assert rows == {
        "api.target.com/graphql::GetBilling": "access_diverged",
        "api.target.com/graphql::GetUser": "same_status_review",
        "api.target.com/graphql::<anonymous>": "role_a_only",
    }
    assert run("export", "-p", "g", "-f", "json", "-o", "r.json").exit_code == EXIT_OK
    report = (tmp_path / "r.json").read_text()
    assert "graphql::GetBilling" in report and "gql-synthetic-key" not in report
    one = run("diff", "-p", "g", "--a", "A", "--b", "B", "--endpoint", "/graphql::GetBilling")
    assert "1 findings" in one.output
