"""Missing vs null vs empty: the three states are never conflated."""

from dataclasses import dataclass

import pytest

from trafficdiff.dedup import signature_of
from trafficdiff.differ import (
    ARRAY_PRESENCE,
    ARRAY_VISIBILITY,
    KEY_PRESENCE,
    NULL_VS_MISSING,
    TYPE_MISMATCH,
    VALUE_CHANGED,
    Change,
    diff_json,
    diff_roles,
    value_state,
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


@pytest.mark.parametrize(
    ("value", "state"),
    [(None, "null"), ("", "empty_string"), ([], "empty_array"), ({}, "empty_object"),
     ("x", "present"), (0, "present"), (False, "present"), ([0], "present"), ({"a": None}, "present")],
)
def test_value_state(value: object, state: str) -> None:
    assert value_state(value) == state


def test_missing_vs_null_is_its_own_informational_kind() -> None:
    assert diff_json({}, {"email": None}) == [Change("$.email", NULL_VS_MISSING, "absent", "null")]
    [d] = diff_roles([Ex(response_body="{}")], [Ex(response_body='{"email": null}')])
    assert d.classification == "informational_observation" and d.confidence == "low"


@pytest.mark.parametrize(
    ("b", "kind", "label"),
    [
        ({"email": ""}, KEY_PRESENCE, "empty_string"),
        ({"items": []}, ARRAY_PRESENCE, "empty_array"),
        ({"meta": {}}, KEY_PRESENCE, "empty_object"),
        ({"email": "[EMAIL]"}, KEY_PRESENCE, "present"),
    ],
)
def test_missing_vs_empty_or_value_stays_structural(b: dict[str, object], kind: str, label: str) -> None:
    [c] = diff_json({}, b)
    assert c == Change(c.path, kind, "absent", label)
    assert c.structural


@pytest.mark.parametrize(
    ("b", "label"),
    [({"k": ""}, "empty_string"), ({"k": []}, "empty_array"), ({"k": {}}, "empty_object"), ({"k": 5}, "number")],
)
def test_null_vs_empty_or_value(b: dict[str, object], label: str) -> None:
    assert diff_json({"k": None}, b) == [Change("$.k", VALUE_CHANGED, "null", label)]


def test_empty_vs_nonempty_string_labelled_without_value() -> None:
    [c] = diff_json({"k": ""}, {"k": "secret-ish"})
    assert c == Change("$.k", VALUE_CHANGED, "empty_string", "string")
    [d] = diff_roles([Ex(response_body='{"k": ""}')], [Ex(response_body='{"k": "secret-ish"}')])
    assert "secret-ish" not in d.diff_summary


def test_empty_containers_of_different_type() -> None:
    assert diff_json({"k": ""}, {"k": []}) == [Change("$.k", TYPE_MISMATCH, "empty_string", "empty_array")]
    assert diff_json({"k": {}}, {"k": []}) == [Change("$.k", TYPE_MISMATCH, "empty_object", "empty_array")]


def test_empty_vs_populated_containers() -> None:
    assert diff_json({"items": []}, {"items": [1]}) == [Change("$.items", ARRAY_VISIBILITY, "[]", "non-empty")]
    assert diff_json({"meta": {}}, {"meta": {"x": 1}}) == [Change("$.meta.x", KEY_PRESENCE, "absent", "present")]


def test_three_states_give_three_distinct_signatures() -> None:
    bodies = ["{}", '{"email": null}', '{"email": ""}', '{"email": "[EMAIL]"}']
    sigs, summaries = set(), set()
    for i, a in enumerate(bodies):
        for b in bodies[i + 1:]:
            [d] = diff_roles([Ex(response_body=a)], [Ex(response_body=b)])
            sigs.add(signature_of(d))
            summaries.add(d.diff_summary)
    # same path everywhere, so kinds + descriptors must separate the pairs
    assert len(summaries) == 6
    assert len(sigs) >= 3  # null_vs_missing / key_presence / value_changed


def test_array_element_props_missing_vs_null() -> None:
    assert diff_json({"u": [{"id": 1}]}, {"u": [{"id": 1, "email": None}]}) == [
        Change("$.u[].email", NULL_VS_MISSING, "absent", "null")
    ]
    assert diff_json({"u": [{"id": 1, "email": None}]}, {"u": [{"id": 1, "email": "[EMAIL]"}]}) == [
        Change("$.u[].email", VALUE_CHANGED, "null", "string")
    ]
    # nullable in one role, concrete in both: no noise
    assert diff_json({"u": [{"e": None}, {"e": "x"}]}, {"u": [{"e": "y"}]}) == []
