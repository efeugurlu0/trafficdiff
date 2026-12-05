import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from trafficdiff.differ import (
    ARRAY_ELEMENT_SCHEMA,
    ARRAY_PRESENCE,
    ARRAY_VISIBILITY,
    BODY_FORMAT,
    ENDPOINT_ONLY_IN_A,
    ENDPOINT_ONLY_IN_B,
    HEADER_PRESENCE,
    KEY_PRESENCE,
    STATUS_CODE,
    TYPE_MISMATCH,
    VALUE_CHANGED,
    Change,
    diff_json,
    diff_roles,
)


@dataclass(frozen=True)
class Ex:
    path: str = "/api/items"
    response_body: str | None = None
    status_code: int = 200
    response_headers: tuple[tuple[str, str], ...] = (("Content-Type", "application/json"),)
    method: str = "GET"
    host: str = "api.target.com"
    query_keys: tuple[str, ...] = ()
    response_mime: str = "application/json"


def _load(fixtures_dir: Path, name: str) -> dict[str, Any]:
    return json.loads((fixtures_dir / name).read_text())


def _pair(doc: dict[str, Any], path: str = "/api/items") -> tuple[Ex, Ex]:
    return Ex(path, json.dumps(doc["a"])), Ex(path, json.dumps(doc["b"]))


def _kinds(changes: list[Change]) -> set[str]:
    return {c.kind for c in changes}


# --- SPEC 3.5 fixtures --------------------------------------------------------

def test_array_visibility_flags_structural(fixtures_dir: Path) -> None:
    a, b = _pair(_load(fixtures_dir, "json_array_visibility.json"))
    [d] = diff_roles([a], [b])
    assert d.classification == "structural_anomaly" and d.confidence == "high"
    assert d.changes == (Change("$.items", ARRAY_VISIBILITY, "[]", "non-empty"),)


def test_array_pagination_not_structural(fixtures_dir: Path) -> None:
    a, b = _pair(_load(fixtures_dir, "json_array_pagination.json"))
    [d] = diff_roles([a], [b])  # page/total values differ: informational only
    assert d.classification == "informational_observation" and d.confidence == "low"
    assert _kinds(list(d.changes)) == {VALUE_CHANGED}
    assert d.diff_paths == ("$.page", "$.total")


def test_schema_diff_flags_structural(fixtures_dir: Path) -> None:
    a, b = _pair(_load(fixtures_dir, "json_schema_diff.json"))
    [d] = diff_roles([a], [b])
    assert d.classification == "structural_anomaly" and d.confidence == "high"
    assert d.changes == (
        Change("$.users[].email", ARRAY_ELEMENT_SCHEMA, "present", "absent"),
        Change("$.users[].name", ARRAY_ELEMENT_SCHEMA, "present", "absent"),
    )


# --- array rules ----------------------------------------------------------------

def test_rule_a_array_key_absent_in_other_role() -> None:
    assert diff_json({"id": 1, "roles": ["admin"]}, {"id": 1}) == [
        Change("$.roles", ARRAY_PRESENCE, "present", "absent")
    ]


def test_length_only_difference_is_ignored() -> None:
    assert diff_json([1, 2, 3], [4]) == []
    assert diff_json({"x": [{"id": 1}]}, {"x": [{"id": 2}, {"id": 3}]}) == []


def test_element_type_change_is_schema_diff() -> None:
    assert diff_json({"ids": [1, 2]}, {"ids": ["a"]}) == [
        Change("$.ids[]", ARRAY_ELEMENT_SCHEMA, "number", "string")
    ]


def test_nested_array_visibility_inside_elements() -> None:
    a = {"orders": [{"id": 1, "lines": []}, {"id": 2, "lines": []}]}
    b = {"orders": [{"id": 1, "lines": [{"sku": "x"}]}]}
    assert diff_json(a, b) == [Change("$.orders[].lines", ARRAY_VISIBILITY, "[]", "non-empty")]


def test_optional_keys_merged_across_elements() -> None:
    """Union schema: a key on any element counts, so page boundaries do not create noise."""
    a = {"x": [{"id": 1}, {"id": 2, "note": "n"}]}
    b = {"x": [{"id": 3, "note": "m"}]}
    assert diff_json(a, b) == []


# --- objects / scalars ------------------------------------------------------------

def test_object_key_presence_is_structural_medium() -> None:
    a, b = Ex(response_body='{"id": 1, "email": "[EMAIL]"}'), Ex(response_body='{"id": 1}')
    [d] = diff_roles([a], [b])
    assert d.changes == (Change("$.email", KEY_PRESENCE, "present", "absent"),)
    assert d.classification == "structural_anomaly" and d.confidence == "medium"


def test_type_mismatch_and_null_handling() -> None:
    assert diff_json({"a": {"x": 1}, "b": None}, {"a": "s", "b": 3}) == [
        Change("$.a", TYPE_MISMATCH, "object", "string"),
        Change("$.b", VALUE_CHANGED, "null", "number"),
    ]


def test_identical_endpoints_produce_nothing() -> None:
    body = '{"items": [{"id": 1}], "ok": true}'
    assert diff_roles([Ex(response_body=body)], [Ex(response_body=body)]) == []


# --- security-critical: status/headers never escalate --------------------------------

def test_status_code_alone_is_never_an_anomaly() -> None:
    a = Ex(response_body='{"error": "x"}', status_code=200)
    b = Ex(response_body='{"error": "x"}', status_code=403)
    [d] = diff_roles([a], [b])
    assert d.changes == (Change("status", STATUS_CODE, "200", "403"),)
    assert d.classification == "informational_observation"


def test_header_presence_is_informational() -> None:
    a = Ex(response_body="{}", response_headers=(("Set-Cookie", "[COOKIE]"),))
    b = Ex(response_body="{}", response_headers=())
    [d] = diff_roles([a], [b])
    assert d.changes == (Change("header.set-cookie", HEADER_PRESENCE, "present", "absent"),)
    assert d.classification == "informational_observation"


def test_values_never_echoed_in_summary() -> None:
    [d] = diff_roles([Ex(response_body='{"n": "alpha"}')], [Ex(response_body='{"n": "beta"}')])
    assert "alpha" not in d.diff_summary and "beta" not in d.diff_summary


# --- edge cases ----------------------------------------------------------------------

def test_endpoint_added_or_removed() -> None:
    res = diff_roles([Ex("/api/a/1"), Ex("/api/shared")], [Ex("/api/shared"), Ex("/api/b")])
    kinds = {r.key.path_template: r.anomaly_types for r in res}
    assert kinds == {"/api/a/{id}": (ENDPOINT_ONLY_IN_A,), "/api/b": (ENDPOINT_ONLY_IN_B,)}
    assert all(r.classification == "informational_observation" for r in res)


def test_ids_in_path_match_same_endpoint() -> None:
    a = Ex("/api/users/1", '{"id": 1, "email": "[EMAIL]"}')
    b = Ex("/api/users/2", '{"id": 2}')
    [d] = diff_roles([a], [b])
    assert d.endpoint_template == "api.target.com/api/users/{id}" and d.method == "GET"


@pytest.mark.parametrize(("ba", "bb"), [("{}", "<html/>"), (None, "[]")])
def test_body_format_mismatch(ba: str | None, bb: str | None) -> None:
    [d] = diff_roles([Ex(response_body=ba)], [Ex(response_body=bb)])
    assert d.anomaly_types == (BODY_FORMAT,) and d.classification == "informational_observation"


def test_endpoint_filter() -> None:
    a = [Ex("/api/x", '{"k": 1}'), Ex("/api/y", '{"k": 1}')]
    b = [Ex("/api/x", "{}"), Ex("/api/y", "{}")]
    assert [d.key.path_template for d in diff_roles(a, b, endpoint="/api/y")] == ["/api/y"]


def test_output_is_deterministic() -> None:
    a = Ex(response_body='{"z": [], "a": {"q": 1}, "m": 1}')
    b = Ex(response_body='{"m": 2, "a": {}, "z": [1]}')
    first, second = diff_roles([a], [b]), diff_roles([a], [b])
    assert first == second and first[0].diff_paths == ("$.a.q", "$.m", "$.z")


def test_body_shape_across_status_classes_is_not_structural() -> None:
    """200 data vs 403 error body: the shape change follows the status, so it stays informational."""
    a = Ex(response_body='{"id": 1, "email": "[EMAIL]"}', status_code=200)
    b = Ex(response_body='{"error": "forbidden"}', status_code=403)
    [d] = diff_roles([a], [b])
    assert KEY_PRESENCE in d.anomaly_types and STATUS_CODE in d.anomaly_types
    assert d.classification == "informational_observation" and d.confidence == "low"
    # same status class keeps structural classification
    a2, b2 = Ex(response_body='{"id": 1, "email": "[EMAIL]"}'), Ex(response_body='{"id": 1}', status_code=201)
    [d2] = diff_roles([a2], [b2])
    assert d2.classification == "structural_anomaly"
