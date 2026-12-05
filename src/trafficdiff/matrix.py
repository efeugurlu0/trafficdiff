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
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from trafficdiff.differ import DiffableExchange, first_per_endpoint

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
