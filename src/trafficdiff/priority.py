"""Deterministic Review Priority (R0-R3): the order in which an analyst should look.

Review Priority orders analyst attention. It is NOT a vulnerability severity
rating and never claims that anything is exploitable. The same inputs always
give the same priority.

- R0  immediate manual review: cross-role identifier overlap on 2xx; a sensitive
      field whose presence differs between auth contexts on same-status 2xx
      responses; an unauthenticated context getting 2xx alongside other contexts.
- R1  high-value anomaly: same-status structural JSON divergence; a
      mass-assignment write-surface candidate not yet seen in any write body.
- R2  normal review: status divergence in the boundary matrix; notable
      `passive_security_observation`s; write-surface candidates already sent.
- R3  low-value / informational: body differences across different status
      classes, value-only or metadata drift, single-context observations.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Literal

ReviewPriority = Literal["R0", "R1", "R2", "R3"]
PRIORITIES: tuple[ReviewPriority, ...] = ("R0", "R1", "R2", "R3")
R0: ReviewPriority = "R0"
R1: ReviewPriority = "R1"
R2: ReviewPriority = "R2"
R3: ReviewPriority = "R3"

PRIORITY_NOTE = (
    "Review Priority (R0-R3) orders analyst attention; it is NOT a vulnerability severity rating."
)
PRIORITY_LEGEND = {
    R0: "immediate manual review",
    R1: "high-value anomaly",
    R2: "normal review",
    R3: "low-value / informational",
}

# structural change kinds that mean "a key is present for one context and not the other"
PRESENCE_KINDS = frozenset({"key_presence", "array_presence", "array_element_schema"})


def rank(priority: str) -> int:
    """0 for R0 ... 3 for R3; unknown values sort last."""
    return PRIORITIES.index(priority) if priority in PRIORITIES else len(PRIORITIES)  # type: ignore[arg-type]


def norm_field(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def normalized_fields(fields: Iterable[str]) -> frozenset[str]:
    return frozenset(f for f in (norm_field(x) for x in fields) if f)


def leaf(path: str) -> str:
    """Normalized last key of a diff path: `$.user.isAdmin` -> `isadmin`, `$.a[].e_mail` -> `email`."""
    parts = [p for p in re.split(r"[.\[\]]+", path) if p and p != "$"]
    return norm_field(parts[-1]) if parts else ""


def is_unauthenticated(role: str, unauth_roles: Iterable[str]) -> bool:
    return norm_field(role) in normalized_fields(unauth_roles)


def finding_priority(
    changes: Iterable[tuple[str, str, bool]],
    status_a: int | None,
    status_b: int | None,
    sensitive_fields: frozenset[str],
) -> tuple[ReviewPriority, str]:
    """Priority of one diff finding from its (path, kind, structural) changes and both statuses."""
    changes = list(changes)
    comparable = status_a is not None and status_b is not None and status_a // 100 == status_b // 100
    structural = comparable and any(s for _, _, s in changes)
    if structural and status_a is not None and 200 <= status_a < 300:
        for path, kind, _ in changes:
            if kind in PRESENCE_KINDS and leaf(path) in sensitive_fields:
                return R0, "sensitive field presence differs between auth contexts on 2xx responses"
    if structural:
        return R1, "same-status structural JSON divergence"
    if status_a is not None and status_b is not None and not comparable:
        return R3, "body differences across different status classes"
    return R3, "informational difference (values, headers, metadata or single context)"
