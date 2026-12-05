"""Array structural diff edge cases: nested, heterogeneous, empty vs populated."""

from dataclasses import dataclass

from trafficdiff.differ import (
    ARRAY_ELEMENT_SCHEMA,
    ARRAY_VISIBILITY,
    TYPE_MISMATCH,
    Change,
    diff_json,
    diff_roles,
)


@dataclass(frozen=True)
class Ex:
    path: str = "/api/items"
    response_body: str | None = None
    status_code: int = 200
    response_headers: tuple[tuple[str, str], ...] = ()
    method: str = "GET"
    host: str = "api.target.com"
    query_keys: tuple[str, ...] = ()
    response_mime: str = "application/json"


# --- nested arrays -----------------------------------------------------------------


def test_nested_array_element_type_change() -> None:
    assert diff_json([[1, 2]], [[{"a": 1}]]) == [Change("$[][]", ARRAY_ELEMENT_SCHEMA, "number", "object")]


def test_nested_array_length_only_is_ignored() -> None:
    assert diff_json({"m": [[1, 2], [3]]}, {"m": [[4, 5, 6, 7]]}) == []


def test_nested_array_depth_change() -> None:
    assert diff_json([[1]], [[[1]]]) == [Change("$[][]", ARRAY_ELEMENT_SCHEMA, "number", "array")]


def test_nested_inner_empty_vs_populated() -> None:
    assert diff_json({"g": [[]]}, {"g": [[{"id": 1}]]}) == [Change("$.g[]", ARRAY_VISIBILITY, "[]", "non-empty")]


def test_nested_object_schema_inside_inner_arrays() -> None:
    a = {"g": [[{"id": 1}]]}
    b = {"g": [[{"id": 1, "role": "admin"}]]}
    assert diff_json(a, b) == [Change("$.g[][].role", ARRAY_ELEMENT_SCHEMA, "absent", "present")]


# --- heterogeneous arrays -----------------------------------------------------------


def test_heterogeneous_identical_shape_is_clean() -> None:
    v = [1, {"id": 1}, None, "x"]
    assert diff_json(v, [2, {"id": 9}, None, "y"]) == []


def test_heterogeneous_null_mixed_in_is_nullable_noise() -> None:
    assert diff_json([1, {"id": 1}, None, "x"], [1, {"id": 1}, "x"]) == []


def test_heterogeneous_type_set_change_still_compares_objects() -> None:
    a = [1, {"id": 1}, None, "x"]
    b = [{"id": 1, "role": "admin"}]
    assert diff_json(a, b) == [
        Change("$[]", ARRAY_ELEMENT_SCHEMA, "number|object|string", "object"),
        Change("$[].role", ARRAY_ELEMENT_SCHEMA, "absent", "present"),
    ]


def test_only_null_elements_vs_objects_is_schema_change() -> None:
    assert diff_json([None, None], [{"id": 1, "role": "admin"}]) == [
        Change("$[]", ARRAY_ELEMENT_SCHEMA, "null", "object")
    ]


def test_heterogeneous_is_order_independent() -> None:
    assert diff_json(["x", None, {"id": 1}, 1], [1, {"id": 2}, "y"]) == []


def test_bool_and_number_are_distinct_types() -> None:
    assert diff_json([True], [1]) == [Change("$[]", ARRAY_ELEMENT_SCHEMA, "boolean", "number")]


# --- empty vs populated -----------------------------------------------------------


def test_empty_vs_populated_object_array_is_high() -> None:
    a = Ex(response_body='{"members": []}')
    b = Ex(response_body='{"members": [{"id": 1, "role": "admin"}]}')
    [d] = diff_roles([a], [b])
    assert d.changes == (Change("$.members", ARRAY_VISIBILITY, "[]", "non-empty"),)
    assert d.classification == "structural_anomaly" and d.confidence == "high"


def test_empty_vs_populated_primitive_array() -> None:
    assert diff_json({"tags": []}, {"tags": ["a", "b"]}) == [Change("$.tags", ARRAY_VISIBILITY, "[]", "non-empty")]
    assert diff_json([], [1]) == [Change("$", ARRAY_VISIBILITY, "[]", "non-empty")]


def test_empty_array_vs_object_is_type_mismatch() -> None:
    assert diff_json({"x": []}, {"x": {"id": 1}}) == [Change("$.x", TYPE_MISMATCH, "empty_array", "object")]


def test_both_empty_is_clean() -> None:
    assert diff_json({"x": [], "y": [[]]}, {"x": [], "y": [[]]}) == []
