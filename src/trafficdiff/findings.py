"""Unified analyst view of findings: diff (`df_`), replay (`rp_`) and passive (`ps_`, v1.2) findings.

Read-only over storage: it never changes evidence. Review state comes from
`anomalies.reviewed` (diff) or `finding_reviews.reviewed_at` (replay); notes from
`finding_reviews`. Replay findings are only loaded with `include_replay`. Passive
findings (computed at read time by `passive.engine`) are loaded when settings are given;
their review state also lives in `finding_reviews`.

Categories: diff and replay findings are `authz`; passive findings are `ssrf`, `xss`,
`cors` or `exposure`. `--min-confidence` applies to passive findings only (diff
confidence has its own meaning and is never filtered by it).

Order is deterministic: Review Priority R0 -> R3, then structural before
informational, then occurrence count (desc), then finding_id.
"""

from __future__ import annotations

import fnmatch
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from trafficdiff.differ import (
    ARRAY_ELEMENT_SCHEMA,
    ARRAY_PRESENCE,
    ARRAY_VISIBILITY,
    BODY_FORMAT,
    BODY_TEXT,
    ENDPOINT_ONLY_IN_A,
    ENDPOINT_ONLY_IN_B,
    HEADER_PRESENCE,
    KEY_PRESENCE,
    NULL_VS_MISSING,
    STATUS_CODE,
    TYPE_MISMATCH,
    VALUE_CHANGED,
)
from trafficdiff.finding_ids import normalize_finding_ref
from trafficdiff.passive import rules as passive_rules
from trafficdiff.passive.engine import PassiveFinding, PassiveResult, PassiveSettings, passive_findings
from trafficdiff.priority import PRIORITIES, rank
from trafficdiff.replay.outcome import OBSERVATIONS
from trafficdiff.storage import AnomalyRow, Repository, legacy_priority
from trafficdiff.tags import endpoint_tags, path_of

DIFF_SIGNAL_TYPES = (
    ARRAY_ELEMENT_SCHEMA, ARRAY_PRESENCE, ARRAY_VISIBILITY, BODY_FORMAT, BODY_TEXT, ENDPOINT_ONLY_IN_A,
    ENDPOINT_ONLY_IN_B, HEADER_PRESENCE, KEY_PRESENCE, NULL_VS_MISSING, STATUS_CODE, TYPE_MISMATCH,
    VALUE_CHANGED, "structural_anomaly", "informational_observation",
)
REPLAY_SIGNAL_TYPES = (
    *OBSERVATIONS, "same_status_review", "access_diverged", "status_diverged", "structure_same",
    "structure_diverged",
)
SIGNAL_TYPES = tuple(dict.fromkeys((*DIFF_SIGNAL_TYPES, *REPLAY_SIGNAL_TYPES, *passive_rules.PASSIVE_TYPES)))
CATEGORY_CHOICES = (*passive_rules.CATEGORIES, "all")


@dataclass(frozen=True, slots=True)
class Finding:
    finding_id: str
    kind: str                        # "diff" | "replay" | "passive"
    review_priority: str
    method: str
    endpoint: str                    # host + path template (diff) or path template (replay)
    baseline_role: str
    compared_role: str
    classification: str              # diff classification, or "replay_observation"
    confidence: str                  # diff confidence, or "-" for replay
    signal_types: tuple[str, ...]    # anomaly kinds (diff) / observation + comparisons (replay)
    diff_paths: tuple[str, ...]
    baseline_status: int | None
    compared_status: int | None
    occurrence_count: int
    reviewed: bool
    reviewed_at: str | None
    note: str | None
    tags: tuple[str, ...]
    operation: str | None = None
    resource_hash: str | None = None
    source: Any = None               # AnomalyRow, or the latest replay result dict

    @property
    def structural(self) -> bool:
        return self.classification == "structural_anomaly"

    @property
    def category(self) -> str:
        return self.source.category if self.kind == "passive" else "authz"

    def sort_key(self) -> tuple[int, int, int, str]:
        return (rank(self.review_priority), 0 if self.structural else 1, -self.occurrence_count, self.finding_id)


def _diff_statuses(row: AnomalyRow) -> tuple[int | None, int | None]:
    """Statuses from the stored evidence JSON (`{"a": {"status": ..}, "b": {...}}`)."""
    try:
        ev = json.loads(row.redacted_evidence) if row.redacted_evidence else {}
    except ValueError:
        return None, None
    if not isinstance(ev, dict):
        return None, None

    def status(side: Any) -> int | None:
        return side.get("status") if isinstance(side, dict) and isinstance(side.get("status"), int) else None

    return status(ev.get("a")), status(ev.get("b"))


def from_anomaly(row: AnomalyRow, note: str | None = None) -> Finding:
    sa, sb = _diff_statuses(row)
    return Finding(
        finding_id=row.finding_id, kind="diff",
        review_priority=row.review_priority or legacy_priority(row.classification),
        method=row.method, endpoint=row.endpoint_template, baseline_role=row.role_a, compared_role=row.role_b,
        classification=row.classification, confidence=row.confidence,
        signal_types=tuple(sorted({*row.anomaly_types, row.classification})), diff_paths=row.diff_paths,
        baseline_status=sa, compared_status=sb, occurrence_count=row.occurrence_count,
        reviewed=row.reviewed, reviewed_at=row.reviewed_at, note=note,
        tags=endpoint_tags(row.endpoint_template), source=row,
    )


def from_replay(rows: Sequence[dict[str, Any]], review: tuple[str | None, str | None] | None) -> Finding:
    """One replay finding from all results sharing its finding_id (rows[0] = latest run)."""
    r = rows[0]
    structure = r.get("structure_comparison") or "-"
    signals = {str(r.get("response_observation") or "other"), str(r.get("baseline_comparison") or "-")}
    if structure in ("same", "diverged"):
        signals.add(f"structure_{structure}")
    signals.discard("-")
    reviewed_at, note = review if review is not None else (None, None)
    op = r.get("operation_identity")
    return Finding(
        finding_id=str(r["finding_id"]), kind="replay", review_priority=str(r.get("review_priority") or "R3"),
        method=str(r["http_method"]), endpoint=str(r["endpoint_identity"]), baseline_role=str(r["source_role"]),
        compared_role=str(r["auth_context"]), classification="replay_observation", confidence="-",
        signal_types=tuple(sorted(signals)), diff_paths=(), baseline_status=r.get("baseline_status"),
        compared_status=r.get("status_code"), occurrence_count=len(rows), reviewed=reviewed_at is not None,
        reviewed_at=reviewed_at, note=note, tags=endpoint_tags(str(r["endpoint_identity"]), op), operation=op,
        resource_hash=r.get("concrete_resource_hash"), source=r,
    )


def from_passive(p: PassiveFinding, review: tuple[str | None, str | None] | None) -> Finding:
    reviewed_at, note = review if review is not None else (None, None)
    return Finding(
        finding_id=p.finding_id, kind="passive", review_priority=p.review_priority, method=p.method,
        endpoint=p.endpoint, baseline_role=",".join(p.roles), compared_role="-", classification=p.finding_type,
        confidence=p.confidence, signal_types=(p.finding_type,), diff_paths=(), baseline_status=None,
        compared_status=None, occurrence_count=p.occurrence_count, reviewed=reviewed_at is not None,
        reviewed_at=reviewed_at, note=note, tags=endpoint_tags(p.endpoint) if p.method != "*" else (),
        source=p,
    )


def load_passive(repo: Repository, project_id: int, settings: PassiveSettings) -> PassiveResult:
    return passive_findings(repo.list_captures(project_id), settings, repo.list_script_facts(project_id))


def load_findings(repo: Repository, project_id: int, include_replay: bool = False,
                  passive: PassiveSettings | PassiveResult | None = None) -> list[Finding]:
    reviews = repo.list_finding_reviews(project_id)
    out = [from_anomaly(r, reviews.get(r.finding_id, (None, None))[1])
           for r in repo.list_anomalies(project_id, include_reviewed=True)]
    if include_replay:
        grouped: dict[str, list[dict[str, Any]]] = {}
        for row in repo.list_replay_findings(project_id):  # latest run first
            grouped.setdefault(str(row["finding_id"]), []).append(row)
        out += [from_replay(rows, reviews.get(fid)) for fid, rows in grouped.items()]
    if passive is not None:
        result = passive if isinstance(passive, PassiveResult) else load_passive(repo, project_id, passive)
        out += [from_passive(p, reviews.get(p.finding_id)) for p in result.findings]
    return sorted(out, key=Finding.sort_key)


class SelectionError(ValueError):
    """Bad filter value (usage error)."""


def parse_priorities(value: str | None) -> tuple[str, ...] | None:
    if value is None:
        return None
    items = tuple(dict.fromkeys(p.strip().upper() for p in value.split(",") if p.strip()))
    bad = [p for p in items if p not in PRIORITIES]
    if not items or bad:
        raise SelectionError(f"--priority takes a comma-separated list of {', '.join(PRIORITIES)}")
    return items


def parse_signal_types(value: str | None) -> tuple[str, ...] | None:
    if value is None:
        return None
    items = tuple(dict.fromkeys(s.strip().lower() for s in value.split(",") if s.strip()))
    bad = [s for s in items if s not in SIGNAL_TYPES]
    if not items or bad:
        raise SelectionError(f"unknown --signal-type {', '.join(bad) or value!r}; one of: {', '.join(SIGNAL_TYPES)}")
    return items


def parse_categories(value: str | None) -> tuple[str, ...] | None:
    """`all` (or nothing) -> None (no filter); else a tuple of categories."""
    if value is None:
        return None
    items = tuple(dict.fromkeys(c.strip().lower() for c in value.split(",") if c.strip()))
    bad = [c for c in items if c not in CATEGORY_CHOICES]
    if not items or bad:
        raise SelectionError(f"--category takes a comma-separated list of {'|'.join(CATEGORY_CHOICES)}")
    return None if "all" in items else items


def parse_confidence(value: str | None) -> str:
    v = (value or "medium").strip().lower()
    if v not in passive_rules.CONFIDENCES:
        raise SelectionError(f"--min-confidence must be one of {', '.join(passive_rules.CONFIDENCES)}")
    return v


def confidence_ok(f: Finding, min_confidence: str | None) -> bool:
    """Passive findings below `min_confidence` are hidden; diff / replay findings never are."""
    if min_confidence is None or f.kind != "passive":
        return True
    return passive_rules.CONFIDENCE_RANK[f.confidence] <= passive_rules.CONFIDENCE_RANK[min_confidence]


def parse_refs(refs: Iterable[str]) -> tuple[str, ...]:
    out: list[str] = []
    for ref in refs:
        fid = normalize_finding_ref(ref)
        if fid is None:
            raise SelectionError(
                f"malformed finding id {ref!r} (expected df_/rp_/ps_ + 16 hex, or a 16-hex signature)")
        out.append(fid)
    return tuple(dict.fromkeys(out))


def endpoint_matches(f: Finding, pattern: str) -> bool:
    candidates = {f.endpoint, path_of(f.endpoint) or f.endpoint, f"{f.method} {f.endpoint}"}
    return any(fnmatch.fnmatchcase(c, pattern) for c in candidates)


def select(findings: Iterable[Finding], *, ids: Sequence[str] = (), endpoint: str | None = None,
           priorities: Sequence[str] | None = None, signal_types: Sequence[str] | None = None,
           unreviewed_only: bool = False, categories: Sequence[str] | None = None,
           min_confidence: str | None = None) -> list[Finding]:
    """AND of every given selector; order of the input is kept."""
    wanted = set(ids)
    out = []
    for f in findings:
        if wanted and f.finding_id not in wanted:
            continue
        if endpoint is not None and not endpoint_matches(f, endpoint):
            continue
        if priorities is not None and f.review_priority not in priorities:
            continue
        if signal_types is not None and not set(signal_types) & set(f.signal_types):
            continue
        if unreviewed_only and f.reviewed:
            continue
        if categories is not None and f.category not in categories:
            continue
        if not confidence_ok(f, min_confidence):
            continue
        out.append(f)
    return out
