"""Module 7 — differ: passive Role A vs Role B structural JSON diff.

Input: normalized (Phase A + B) exchanges for two role labels.
Output: one `EndpointDiff` per endpoint that differs, classified strictly as
`structural_anomaly` or `informational_observation`.

Rules (SPEC 3.5):
- Status codes, headers, scalar values and endpoint presence are only ever
  informational; they never make a record a `structural_anomaly` on their own.
- Body shape differences between responses of different status classes
  (e.g. a 200 payload vs a 403 error body) are a consequence of the status
  difference, so such records stay `informational_observation` / low; the
  status pair itself belongs to the Authorization Boundary Matrix (`matrix.py`).
- Array length difference alone is ignored (anti-pagination noise).
- Arrays are `structural_anomaly` only when (a) the key is an array in one role
  and absent in the other, (b) the merged element key/type schema differs, or
  (c) one role has `[]` and the other a non-empty array.
- Array elements are compared by merged schema, never element by element.

Missing vs null vs empty (never conflated):
- A key's state is one of `absent` (missing), `null`, `empty_string`,
  `empty_array`, `empty_object`, or `present` (non-empty value). Change
  descriptors use these labels, so `{}` / `{"k": null}` / `{"k": ""}` always
  produce different evidence.
- missing vs null is `null_vs_missing` (informational: serializers commonly
  omit nulls). missing vs any other state stays `key_presence` /
  `array_presence` (structural). null vs a value, and empty vs non-empty
  strings, are `value_changed` with state descriptors; `[]` vs non-empty is
  `array_visibility` as before.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from trafficdiff.importer import Header
from trafficdiff.inventory import EndpointKey, endpoint_key

Classification = Literal["informational_observation", "structural_anomaly"]
Confidence = Literal["low", "medium", "high"]

# kinds that come from SPEC 3.5 array rules (a), (b), (c)
ARRAY_PRESENCE = "array_presence"
ARRAY_ELEMENT_SCHEMA = "array_element_schema"
ARRAY_VISIBILITY = "array_visibility"
# other structural kinds
KEY_PRESENCE = "key_presence"
TYPE_MISMATCH = "type_mismatch"
# informational kinds
VALUE_CHANGED = "value_changed"
NULL_VS_MISSING = "null_vs_missing"
STATUS_CODE = "status_code"
HEADER_PRESENCE = "header_presence"
BODY_FORMAT = "body_format"
BODY_TEXT = "body_text"
ENDPOINT_ONLY_IN_A = "endpoint_only_in_a"
ENDPOINT_ONLY_IN_B = "endpoint_only_in_b"

ARRAY_RULE_KINDS = frozenset({ARRAY_PRESENCE, ARRAY_ELEMENT_SCHEMA, ARRAY_VISIBILITY})
STRUCTURAL_KINDS = ARRAY_RULE_KINDS | {KEY_PRESENCE, TYPE_MISMATCH}


class DiffableExchange(Protocol):
    @property
    def method(self) -> str: ...
    @property
    def host(self) -> str: ...
    @property
    def path(self) -> str: ...
    @property
    def query_keys(self) -> tuple[str, ...]: ...
    @property
    def response_mime(self) -> str: ...
    @property
    def status_code(self) -> int: ...
    @property
    def response_headers(self) -> tuple[Header, ...]: ...
    @property
    def response_body(self) -> str | None: ...


@dataclass(frozen=True, slots=True, order=True)
class Change:
    path: str
    kind: str
    a: str | None = None  # short, already-redacted description of role A side
    b: str | None = None

    @property
    def structural(self) -> bool:
        return self.kind in STRUCTURAL_KINDS


@dataclass(frozen=True, slots=True)
class EndpointDiff:
    key: EndpointKey
    changes: tuple[Change, ...]
    status_a: int | None
    status_b: int | None

    @property
    def method(self) -> str:
        return self.key.method

    @property
    def endpoint_template(self) -> str:
        return f"{self.key.host}{self.key.path_template}"

    @property
    def anomaly_types(self) -> tuple[str, ...]:
        return tuple(sorted({c.kind for c in self.changes}))

    @property
    def diff_paths(self) -> tuple[str, ...]:
        return tuple(sorted({c.path for c in self.changes}))

    @property
    def comparable(self) -> bool:
        """Both roles answered with the same status class (2xx vs 2xx, 4xx vs 4xx, ...)."""
        return (self.status_a is not None and self.status_b is not None
                and self.status_a // 100 == self.status_b // 100)

    @property
    def classification(self) -> Classification:
        structural = self.comparable and any(c.structural for c in self.changes)
        return "structural_anomaly" if structural else "informational_observation"

    @property
    def confidence(self) -> Confidence:
        if not self.comparable:
            return "low"
        kinds = {c.kind for c in self.changes}
        if kinds & ARRAY_RULE_KINDS:
            return "high"
        if kinds & STRUCTURAL_KINDS:
            return "medium"
        return "low"

    @property
    def diff_summary(self) -> str:
        return "; ".join(_describe(c) for c in self.changes)


def _describe(c: Change) -> str:
    detail = f" (A: {c.a}, B: {c.b})" if c.a is not None or c.b is not None else ""
    return f"{c.kind} at {c.path}{detail}"


# --- JSON structural diff ------------------------------------------------------

ABSENT = "absent"
PRESENT = "present"
NULL = "null"
EMPTY_STRING = "empty_string"
EMPTY_ARRAY = "empty_array"
EMPTY_OBJECT = "empty_object"


def value_state(value: Any) -> str:
    """State label of a present value: null, empty_* or present."""
    if value is None:
        return NULL
    if value == "" and isinstance(value, str):
        return EMPTY_STRING
    if isinstance(value, list) and not value:
        return EMPTY_ARRAY
    if isinstance(value, dict) and not value:
        return EMPTY_OBJECT
    return PRESENT


def type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


@dataclass(slots=True)
class Schema:
    """Merged key/type schema of all elements seen at one position."""

    types: set[str] = field(default_factory=set)
    props: dict[str, Schema] = field(default_factory=dict)
    items: Schema | None = None
    nonempty: bool = False

    def add(self, value: Any) -> Schema:
        self.types.add(type_name(value))
        if isinstance(value, dict):
            for k, v in value.items():
                self.props.setdefault(k, Schema()).add(v)
        elif isinstance(value, list) and value:
            self.nonempty = True
            if self.items is None:
                self.items = Schema()
            for v in value:
                self.items.add(v)
        return self

    def concrete_types(self) -> set[str]:
        return self.types - {"null"}


def schema_of(elements: Iterable[Any]) -> Schema:
    s = Schema()
    for e in elements:
        s.add(e)
    return s


def _types_label(types: set[str]) -> str:
    return "|".join(sorted(types)) if types else NULL


def _diff_schema(sa: Schema, sb: Schema, path: str, out: list[Change], element: bool = True) -> None:
    """Compare two merged schemas.

    `element` is True at an array element position (`$.x[]`) and False for a
    property of object elements (`$.x[].k`). Hardening rules:
    - heterogeneous arrays compare the set of concrete element types, and still
      recurse into the object / array members both sides share;
    - nulls mixed with concrete values are nullable noise; a position that is
      only ever null on one side is reported (element: schema change, property:
      value_changed, mirroring the plain-object null rule);
    - nested arrays recurse with `[]` appended per level.
    """
    ta, tb = sa.concrete_types(), sb.concrete_types()
    if ta != tb and (ta or tb):
        if ta and tb:
            out.append(Change(path, ARRAY_ELEMENT_SCHEMA, _types_label(ta), _types_label(tb)))
        elif sa.types and sb.types:  # one side only ever null
            kind = ARRAY_ELEMENT_SCHEMA if element else VALUE_CHANGED
            out.append(Change(path, kind, _types_label(ta), _types_label(tb)))
    if "object" in ta and "object" in tb:
        for k in sorted(sa.props.keys() | sb.props.keys()):
            p = f"{path}.{k}"
            pa, pb = sa.props.get(k), sb.props.get(k)
            if pa is None or pb is None:
                only = pa if pa is not None else pb
                assert only is not None
                kind = ARRAY_ELEMENT_SCHEMA if only.concrete_types() else NULL_VS_MISSING
                label = PRESENT if kind == ARRAY_ELEMENT_SCHEMA else NULL
                out.append(Change(p, kind, label if pa is not None else ABSENT, label if pb is not None else ABSENT))
            else:
                _diff_schema(pa, pb, p, out, element=False)
    if "array" in ta and "array" in tb:
        if sa.nonempty != sb.nonempty:
            out.append(Change(path, ARRAY_VISIBILITY, _len_label(sa.nonempty), _len_label(sb.nonempty)))
        elif sa.items is not None and sb.items is not None:
            _diff_schema(sa.items, sb.items, f"{path}[]", out)


def _len_label(nonempty: bool) -> str:
    return "non-empty" if nonempty else "[]"


def diff_json(a: Any, b: Any, path: str = "$") -> list[Change]:
    """Structural diff of two parsed JSON documents (Role A vs Role B)."""
    out: list[Change] = []
    _diff_value(a, b, path, out)
    return sorted(out)


def _state_or_type(value: Any) -> str:
    """Descriptor for one side of a value/type change: empty states win over type names."""
    state = value_state(value)
    return type_name(value) if state == PRESENT else state


def _diff_value(a: Any, b: Any, path: str, out: list[Change]) -> None:
    ta, tb = type_name(a), type_name(b)
    if ta != tb:
        kind = VALUE_CHANGED if NULL in (ta, tb) else TYPE_MISMATCH
        out.append(Change(path, kind, _state_or_type(a), _state_or_type(b)))
        return
    if isinstance(a, dict):
        for k in sorted(a.keys() | b.keys()):
            p = f"{path}.{k}"
            if k in a and k in b:
                _diff_value(a[k], b[k], p, out)
                continue
            present = a[k] if k in a else b[k]
            state = value_state(present)
            if state == NULL:
                kind = NULL_VS_MISSING
            elif isinstance(present, list):
                kind = ARRAY_PRESENCE
            else:
                kind = KEY_PRESENCE
            out.append(Change(p, kind, state if k in a else ABSENT, state if k in b else ABSENT))
    elif isinstance(a, list):
        if bool(a) != bool(b):  # rule (c); pure length difference is ignored
            out.append(Change(path, ARRAY_VISIBILITY, _len_label(bool(a)), _len_label(bool(b))))
        elif a and b:  # rule (b)
            _diff_schema(schema_of(a), schema_of(b), f"{path}[]", out)
    elif a != b:
        sa, sb = value_state(a), value_state(b)
        if sa != sb:  # "" vs "x": state labels only, never the value
            out.append(Change(path, VALUE_CHANGED, _state_or_type(a), _state_or_type(b)))
        else:
            out.append(Change(path, VALUE_CHANGED))  # values are not echoed: evidence lives elsewhere


# --- exchange / endpoint level -----------------------------------------------------

def _parse(body: str | None) -> tuple[bool, Any]:
    if not body:
        return False, None
    try:
        return True, json.loads(body)
    except ValueError:
        return False, None


IgnorePath = Callable[[str], bool]


def diff_exchanges(a: DiffableExchange, b: DiffableExchange, ignore: IgnorePath | None = None) -> list[Change]:
    """All changes between two exchanges; `ignore(path)` drops JSON body changes (noise rules)."""
    changes: list[Change] = []
    if a.status_code != b.status_code:
        changes.append(Change("status", STATUS_CODE, str(a.status_code), str(b.status_code)))

    names_a = {n.lower() for n, _ in a.response_headers}
    names_b = {n.lower() for n, _ in b.response_headers}
    for n in sorted(names_a ^ names_b):
        changes.append(Change(f"header.{n}", HEADER_PRESENCE,
                              "present" if n in names_a else "absent",
                              "present" if n in names_b else "absent"))

    ja, va = _parse(a.response_body)
    jb, vb = _parse(b.response_body)
    if ja and jb:
        changes.extend(c for c in diff_json(va, vb) if ignore is None or not ignore(c.path))
    elif ja != jb:
        changes.append(Change("$", BODY_FORMAT, "json" if ja else "non-json", "json" if jb else "non-json"))
    elif (a.response_body or "") != (b.response_body or ""):
        changes.append(Change("$", BODY_TEXT))
    return sorted(changes)


def first_per_endpoint(items: Iterable[DiffableExchange]) -> dict[EndpointKey, DiffableExchange]:
    """First capture per endpoint (input order) is that role's representative."""
    out: dict[EndpointKey, DiffableExchange] = {}
    for ex in items:
        out.setdefault(endpoint_key(ex), ex)
    return out


def diff_roles(
    role_a: Sequence[DiffableExchange],
    role_b: Sequence[DiffableExchange],
    endpoint: str | None = None,
    ignore: IgnorePath | None = None,
) -> list[EndpointDiff]:
    """Compare matching endpoints across roles; `endpoint` filters by path template.

    `ignore` is the noise filter for JSON paths (`noise.ignore_json_paths`).
    """
    ga, gb = first_per_endpoint(role_a), first_per_endpoint(role_b)
    results: list[EndpointDiff] = []
    for key in sorted(ga.keys() | gb.keys()):
        if endpoint is not None and endpoint not in (key.path_template, f"{key.host}{key.path_template}"):
            continue
        ea, eb = ga.get(key), gb.get(key)
        if ea is None or eb is None:
            kind = ENDPOINT_ONLY_IN_A if eb is None else ENDPOINT_ONLY_IN_B
            changes: tuple[Change, ...] = (Change("endpoint", kind),)
        else:
            changes = tuple(diff_exchanges(ea, eb, ignore))
        if changes:
            results.append(EndpointDiff(
                key=key,
                changes=changes,
                status_a=ea.status_code if ea else None,
                status_b=eb.status_code if eb else None,
            ))
    return results
