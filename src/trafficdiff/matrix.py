"""Authorization Boundary Matrix: neutral Role A vs Role B status observations.

For every normalized endpoint (method + host + path template + query keys +
content type) the first capture per role is taken (same rule as the differ) and
its HTTP status code is recorded side by side. Each row gets one neutral
observation label:

- `same_status_review`: both roles got the same status code; the response
  shape is what needs manual review.
- `access_diverged`: one role got a 2xx and the other 401, 403 or 404.
- `status_diverged`: any other status difference (e.g. 200 vs 500, 302 vs 200).
- `role_a_only` / `role_b_only`: the endpoint was only captured for one role.

These are supporting observations, never findings: they are not stored as
anomalies, never affect structural classification, and never claim that
anything is exploitable.

`build_role_matrix` generalizes this to N auth contexts (see below).
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from trafficdiff.differ import DiffableExchange, IgnorePath, diff_exchanges, first_per_endpoint
from trafficdiff.inventory import EndpointKey, endpoint_key
from trafficdiff.priority import PRIORITY_NOTE, R0, R1, R2, R3, ReviewPriority, is_unauthenticated, rank

Observation = Literal["same_status_review", "access_diverged", "status_diverged", "role_a_only", "role_b_only"]

SAME_STATUS_REVIEW: Observation = "same_status_review"
ACCESS_DIVERGED: Observation = "access_diverged"
STATUS_DIVERGED: Observation = "status_diverged"
ROLE_A_ONLY: Observation = "role_a_only"
ROLE_B_ONLY: Observation = "role_b_only"

# Rows kept first when a budget forces rows out (export only).
OBSERVATION_PRIORITY: tuple[Observation, ...] = (
    ACCESS_DIVERGED, SAME_STATUS_REVIEW, STATUS_DIVERGED, ROLE_A_ONLY, ROLE_B_ONLY,
)
DENIED_STATUSES = frozenset({401, 403, 404})
COLUMNS = ("Method", "Endpoint", "Role A Status", "Role B Status", "Observation")
NOTE = (
    "Supporting observations only (first capture per endpoint per role). "
    "Status codes are context, not findings, and say nothing about exploitability."
)


def _ok(status: int) -> bool:
    return 200 <= status < 300


def observe(status_a: int | None, status_b: int | None) -> Observation:
    if status_a is None and status_b is None:
        raise ValueError("an endpoint must be captured for at least one role")
    if status_b is None:
        return ROLE_A_ONLY
    if status_a is None:
        return ROLE_B_ONLY
    if status_a == status_b:
        return SAME_STATUS_REVIEW
    if (_ok(status_a) and status_b in DENIED_STATUSES) or (_ok(status_b) and status_a in DENIED_STATUSES):
        return ACCESS_DIVERGED
    return STATUS_DIVERGED


@dataclass(frozen=True, slots=True)
class MatrixRow:
    method: str
    endpoint: str
    status_a: int | None
    status_b: int | None
    observation: Observation

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "endpoint": self.endpoint,
            "role_a_status": self.status_a,
            "role_b_status": self.status_b,
            "observation": self.observation,
        }


@dataclass(frozen=True, slots=True)
class BoundaryMatrix:
    role_a: str
    role_b: str
    rows: tuple[MatrixRow, ...]
    omitted: int = 0  # rows dropped to fit an export budget

    def to_dict(self) -> dict[str, Any]:
        return {
            "role_a": self.role_a,
            "role_b": self.role_b,
            "note": NOTE,
            "rows": [r.to_dict() for r in self.rows],
            "omitted": self.omitted,
        }


def build_matrix(
    role_a: Sequence[DiffableExchange],
    role_b: Sequence[DiffableExchange],
    label_a: str = "A",
    label_b: str = "B",
) -> BoundaryMatrix:
    """One row per normalized endpoint, sorted by endpoint key (deterministic)."""
    ga, gb = first_per_endpoint(role_a), first_per_endpoint(role_b)
    rows: list[MatrixRow] = []
    for key in sorted(ga.keys() | gb.keys()):
        ea, eb = ga.get(key), gb.get(key)
        sa = ea.status_code if ea is not None else None
        sb = eb.status_code if eb is not None else None
        q = f"?{','.join(key.query_keys)}" if key.query_keys else ""
        rows.append(MatrixRow(key.method, f"{key.host}{key.path_template}{q}", sa, sb, observe(sa, sb)))
    return BoundaryMatrix(label_a, label_b, tuple(rows))


def keep_rows(matrix: BoundaryMatrix, n: int) -> BoundaryMatrix:
    """Keep the n highest-priority rows (display order unchanged); count the rest as omitted."""
    if n >= len(matrix.rows):
        return matrix
    ranked = sorted(range(len(matrix.rows)),
                    key=lambda i: (OBSERVATION_PRIORITY.index(matrix.rows[i].observation), i))
    keep = sorted(ranked[:max(0, n)])
    return BoundaryMatrix(matrix.role_a, matrix.role_b, tuple(matrix.rows[i] for i in keep),
                          matrix.omitted + len(matrix.rows) - len(keep))


# --- rendering ---------------------------------------------------------------------------

def _cell(value: object) -> str:
    text = "-" if value is None else str(value)
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def render_matrix_md(matrix: BoundaryMatrix, heading: str = "#") -> str:
    lines = [
        f"{heading} Authorization boundary matrix",
        "",
        f"Role A = `{_cell(matrix.role_a)}`, Role B = `{_cell(matrix.role_b)}`. {NOTE}",
        "",
        "| " + " | ".join(COLUMNS) + " |",
        "|" + "|".join("---" for _ in COLUMNS) + "|",
    ]
    for r in matrix.rows:
        lines.append("| " + " | ".join(
            _cell(v) for v in (r.method, r.endpoint, r.status_a, r.status_b, r.observation)
        ) + " |")
    if matrix.omitted:
        lines += ["", f"{matrix.omitted} rows omitted (budget)."]
    return "\n".join(lines) + "\n"


def render_matrix_json(matrix: BoundaryMatrix) -> str:
    return json.dumps(matrix.to_dict(), ensure_ascii=False, indent=1) + "\n"


def summarize(rows: Iterable[MatrixRow]) -> str:
    counts: dict[str, int] = {}
    for r in rows:
        counts[r.observation] = counts.get(r.observation, 0) + 1
    return ", ".join(f"{counts[o]} {o}" for o in OBSERVATION_PRIORITY if counts.get(o))


# --- N-role Authorization Boundary Matrix (v0.3) ------------------------------------------------
#
# Any number of auth contexts (`admin`, `member`, `guest`, `unauth`, ...). Two
# distinct views are kept apart:
#   - endpoint level: first capture per endpoint per context -> status codes, a
#     same-status 2xx schema comparison, a neutral observation and a Review Priority;
#   - concrete-resource level: every capture, grouped by `concrete_resource_hash`
#     (never shown) -> per-context resource counts, resources seen by several
#     contexts and how many of those got different status classes.
# The two-role `BoundaryMatrix` above is unchanged (`--a/--b` workflows).

NObservation = Literal["same_status_review", "access_diverged", "status_diverged", "single_context_only"]
SINGLE_CONTEXT_ONLY: NObservation = "single_context_only"
N_OBSERVATION_ORDER: tuple[NObservation, ...] = (
    ACCESS_DIVERGED, SAME_STATUS_REVIEW, STATUS_DIVERGED, SINGLE_CONTEXT_ONLY,
)
SCHEMA_SAME, SCHEMA_DIVERGED, SCHEMA_NA = "same", "diverged", "-"
RESOURCE_NOTE = (
    "Concrete resources are counted by keyed hash (values never shown). Shared = resources captured "
    "for 2+ contexts; status mismatch = shared resources answered with different status classes."
)


def observe_n(statuses: Sequence[int | None]) -> NObservation:
    seen = [s for s in statuses if s is not None]
    if not seen:
        raise ValueError("an endpoint must be captured for at least one context")
    if len(seen) == 1:
        return SINGLE_CONTEXT_ONLY
    if len(set(seen)) == 1:
        return SAME_STATUS_REVIEW
    if any(_ok(s) for s in seen) and any(s in DENIED_STATUSES for s in seen):
        return ACCESS_DIVERGED
    return STATUS_DIVERGED


@dataclass(frozen=True, slots=True)
class RoleMatrixRow:
    method: str
    endpoint: str
    statuses: tuple[int | None, ...]  # aligned with RoleMatrix.roles
    observation: NObservation
    schema: str
    review_priority: ReviewPriority
    reason: str

    def to_dict(self, roles: Sequence[str]) -> dict[str, Any]:
        return {
            "method": self.method,
            "endpoint": self.endpoint,
            "statuses": dict(zip(roles, self.statuses, strict=True)),
            "schema_2xx": self.schema,
            "observation": self.observation,
            "review_priority": self.review_priority,
            "priority_reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class ResourceRow:
    method: str
    endpoint: str
    resources: tuple[int, ...]  # distinct concrete resources per context
    shared: int
    status_mismatch: int
    review_priority: ReviewPriority
    reason: str

    def to_dict(self, roles: Sequence[str]) -> dict[str, Any]:
        return {
            "method": self.method,
            "endpoint": self.endpoint,
            "resources_per_context": dict(zip(roles, self.resources, strict=True)),
            "shared_resources": self.shared,
            "status_class_mismatches": self.status_mismatch,
            "review_priority": self.review_priority,
            "priority_reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class RoleMatrix:
    roles: tuple[str, ...]
    unauthenticated: tuple[str, ...]
    rows: tuple[RoleMatrixRow, ...]
    resources: tuple[ResourceRow, ...] = ()
    omitted: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "roles": list(self.roles),
            "unauthenticated_contexts": list(self.unauthenticated),
            "note": NOTE,
            "review_priority_note": PRIORITY_NOTE,
            "rows": [r.to_dict(self.roles) for r in self.rows],
            "resource_note": RESOURCE_NOTE,
            "resources": [r.to_dict(self.roles) for r in self.resources],
            "omitted": self.omitted,
        }


def _label(key: EndpointKey) -> str:
    q = f"?{','.join(key.query_keys)}" if key.query_keys else ""
    return f"{key.host}{key.path_template}{q}"


def _schema(firsts: Sequence[DiffableExchange | None], ignore: IgnorePath | None) -> str:
    ok = [e for e in firsts if e is not None and _ok(e.status_code)]
    if len(ok) < 2:
        return SCHEMA_NA
    for i in range(len(ok)):
        for j in range(i + 1, len(ok)):
            if any(c.structural for c in diff_exchanges(ok[i], ok[j], ignore)):
                return SCHEMA_DIVERGED
    return SCHEMA_SAME


def _row_priority(roles: Sequence[str], statuses: Sequence[int | None], obs: NObservation, schema: str,
                  unauth: frozenset[str]) -> tuple[ReviewPriority, str]:
    ok_roles = [r for r, s in zip(roles, statuses, strict=True) if s is not None and _ok(s)]
    if any(r in unauth for r in ok_roles) and any(r not in unauth for r in ok_roles):
        return R0, "unauthenticated context got 2xx alongside other auth contexts"
    if schema == SCHEMA_DIVERGED:
        return R1, "same-status 2xx structural JSON divergence across contexts"
    if obs in (ACCESS_DIVERGED, STATUS_DIVERGED):
        return R2, "status divergence across contexts"
    return R3, "same status everywhere or a single context only"


def _resource_rows(roles: Sequence[str], sides: Mapping[str, Sequence[DiffableExchange]],
                   unauth: frozenset[str]) -> list[ResourceRow]:
    # endpoint -> resource hash -> context -> first status
    seen: dict[EndpointKey, dict[str, dict[str, int]]] = {}
    for role in roles:
        for ex in sides.get(role, ()):
            h = getattr(ex, "concrete_resource_hash", None)
            if not h:
                continue
            seen.setdefault(endpoint_key(ex), {}).setdefault(h, {}).setdefault(role, ex.status_code)
    out: list[ResourceRow] = []
    for key in sorted(seen):
        per_res = seen[key]
        counts = tuple(sum(1 for ctx in per_res.values() if role in ctx) for role in roles)
        shared = [ctx for ctx in per_res.values() if len(ctx) >= 2]
        mismatch = sum(1 for ctx in shared if len({s // 100 for s in ctx.values()}) > 1)
        unauth_ok = any(
            any(r in unauth and _ok(s) for r, s in ctx.items()) and any(r not in unauth and _ok(s) for r, s in ctx.items())
            for ctx in shared
        )
        if unauth_ok:
            prio, why = R0, "same concrete resource answered 2xx to an unauthenticated and another context"
        elif mismatch:
            prio, why = R2, "same concrete resource answered with different status classes"
        else:
            prio, why = R3, "no cross-context status difference on shared resources"
        out.append(ResourceRow(key.method, _label(key), counts, len(shared), mismatch, prio, why))
    return out


def _n_sort(rows: Iterable[Any]) -> list[Any]:
    return sorted(rows, key=lambda r: (rank(r.review_priority), r.endpoint, r.method))


def build_role_matrix(
    sides: Mapping[str, Sequence[DiffableExchange]],
    roles: Sequence[str] | None = None,
    unauthenticated_roles: Iterable[str] = (),
    ignore: IgnorePath | None = None,
) -> RoleMatrix:
    """N-context matrix; rows sorted by Review Priority (R0 first), then endpoint."""
    order = tuple(roles) if roles is not None else tuple(sorted(sides))
    unauth = frozenset(r for r in order if is_unauthenticated(r, unauthenticated_roles))
    firsts = {r: first_per_endpoint(sides.get(r, ())) for r in order}
    keys = sorted(set().union(*(f.keys() for f in firsts.values())) if firsts else set())
    rows: list[RoleMatrixRow] = []
    for key in keys:
        exs = [firsts[r].get(key) for r in order]
        statuses = tuple(e.status_code if e is not None else None for e in exs)
        obs = observe_n(statuses)
        schema = _schema(exs, ignore)
        prio, why = _row_priority(order, statuses, obs, schema, unauth)
        rows.append(RoleMatrixRow(key.method, _label(key), statuses, obs, schema, prio, why))
    return RoleMatrix(order, tuple(sorted(unauth)), tuple(_n_sort(rows)),
                      tuple(_n_sort(_resource_rows(order, sides, unauth))))


def keep_role_rows(m: RoleMatrix, n: int) -> RoleMatrix:
    """Keep the n highest-priority rows (endpoint rows first, then resource rows)."""
    total = len(m.rows) + len(m.resources)
    if n >= total:
        return m
    n = max(0, n)
    rows = m.rows[:n]
    res = m.resources[:max(0, n - len(rows))]
    return RoleMatrix(m.roles, m.unauthenticated, rows, res, m.omitted + total - len(rows) - len(res))


def render_role_matrix_md(m: RoleMatrix, heading: str = "#") -> str:
    ctx = ", ".join(f"`{_cell(r)}`" for r in m.roles)
    unauth = ", ".join(f"`{_cell(r)}`" for r in m.unauthenticated) or "none"
    cols = ("Priority", "Method", "Endpoint", *m.roles, "Schema (2xx)", "Observation")
    lines = [
        f"{heading} Authorization boundary matrix ({len(m.roles)} auth contexts)",
        "",
        f"Auth contexts: {ctx}. Unauthenticated: {unauth}. {NOTE}",
        "",
        PRIORITY_NOTE,
        "",
        "| " + " | ".join(_cell(c) for c in cols) + " |",
        "|" + "|".join("---" for _ in cols) + "|",
    ]
    for r in m.rows:
        lines.append("| " + " | ".join(_cell(v) for v in (
            r.review_priority, r.method, r.endpoint, *r.statuses, r.schema, r.observation)) + " |")
    lines += ["", f"{heading}# Concrete resource observations", "", RESOURCE_NOTE, ""]
    if m.resources:
        rcols = ("Priority", "Method", "Endpoint", *m.roles, "Shared", "Status mismatch")
        lines += ["| " + " | ".join(_cell(c) for c in rcols) + " |", "|" + "|".join("---" for _ in rcols) + "|"]
        for res in m.resources:
            lines.append("| " + " | ".join(_cell(v) for v in (
                res.review_priority, res.method, res.endpoint, *res.resources, res.shared,
                res.status_mismatch)) + " |")
    else:
        lines.append("None recorded.")
    if m.omitted:
        lines += ["", f"{m.omitted} rows omitted (budget)."]
    return "\n".join(lines) + "\n"


def render_role_matrix_json(m: RoleMatrix) -> str:
    return json.dumps(m.to_dict(), ensure_ascii=False, indent=1) + "\n"


def summarize_role_matrix(m: RoleMatrix) -> str:
    counts: dict[str, int] = {}
    for r in m.rows:
        counts[r.review_priority] = counts.get(r.review_priority, 0) + 1
    return ", ".join(f"{counts[p]} {p}" for p in ("R0", "R1", "R2", "R3") if counts.get(p))
