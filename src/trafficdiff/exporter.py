"""Module 9 — exporter: priority-based budget truncation + Markdown/JSON writers.

SPEC 3.7:
- Each record has exactly: signature_id, review_priority, endpoint, classification,
  confidence, occurrence_count, diff_summary, redacted_evidence, limitations.
- Classification is only `informational_observation` | `structural_anomaly`.
- Over the per-item budget (default 1,500 chars) or the total `--budget`, text is
  shortened in this order: redacted_evidence, then diff_summary, then limitations,
  each cut cleanly with `... [truncated N chars]`. The other five fields are
  never touched. Output is built from Python objects, so JSON is always valid.
- If the report still exceeds the total budget with every truncatable field at
  its minimum, whole lowest-priority records are omitted and counted in `omitted`.
- Reviewed records are skipped unless `include_reviewed`.

Output is deterministic: no timestamps, stable record order (Review Priority
R0 -> R3, then structural first, then confidence, then occurrence_count desc,
then signature_id). Every record carries `review_priority`; the report states
that Review Priority orders analyst attention and is NOT a severity rating.

Optional Authorization Boundary Matrix section (supporting observations, never
findings): it may use at most `MATRIX_BUDGET_SHARE` of the total budget, so
findings always keep the rest. Rows that do not fit are dropped lowest
observation priority first and counted in the section's `omitted`.

Optional review signals section (identifier overlap, mass-assignment surface;
also never findings): capped at `SIGNALS_BUDGET_SHARE` of the total budget, so
matrix + signals together never take more than 40% and findings keep at least
60%. Signals that do not fit are dropped lowest priority first and counted.
An empty signals set adds nothing to the report.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Literal

from trafficdiff.matrix import (
    BoundaryMatrix,
    RoleMatrix,
    keep_role_rows,
    keep_rows,
    render_matrix_md,
    render_role_matrix_md,
)
from trafficdiff.redactor import EMAIL, EMAIL_RE, JWT, JWT_RE
from trafficdiff.signals import ReviewSignals, keep_signals, render_signals_md
from trafficdiff.priority import PRIORITIES, PRIORITY_NOTE, rank
from trafficdiff.storage import AnomalyRow, legacy_priority

Format = Literal["md", "json"]
AnyMatrix = BoundaryMatrix | RoleMatrix  # two-role (v0.2 layout) or N-role (v0.3)
Record = dict[str, Any]

CLASSIFICATIONS = ("structural_anomaly", "informational_observation")
CONFIDENCES = ("high", "medium", "low")
FIELDS = (
    "signature_id", "review_priority", "endpoint", "classification", "confidence", "occurrence_count",
    "diff_summary", "redacted_evidence", "limitations",
)
TRUNCATION_ORDER = ("redacted_evidence", "diff_summary", "limitations")
PROTECTED = frozenset(FIELDS) - frozenset(TRUNCATION_ORDER)
DEFAULT_BUDGET = 8000
DEFAULT_PER_ITEM_BUDGET = 1500
MATRIX_BUDGET_SHARE = 0.25
SIGNALS_BUDGET_SHARE = 0.15


class ExportError(ValueError):
    pass


# --- text truncation -------------------------------------------------------------

def _marker(n: int) -> str:
    return f"... [truncated {n} chars]"


def truncate_text(text: str, max_len: int) -> str:
    """Return text of at most max_len chars (or the bare marker if max_len is tiny)."""
    if len(text) <= max_len:
        return text
    keep = max(0, max_len - len(_marker(len(text))))
    while keep > 0 and keep + len(_marker(len(text) - keep)) > max_len:
        keep -= 1
    return text[:keep] + _marker(len(text) - keep)


def _guard(text: str) -> str:
    return JWT_RE.sub(JWT, EMAIL_RE.sub(EMAIL, text))


# --- records -------------------------------------------------------------------------

def to_record(row: AnomalyRow) -> Record:
    if row.classification not in CLASSIFICATIONS:
        raise ExportError(f"invalid classification {row.classification!r}")
    if row.confidence not in CONFIDENCES:
        raise ExportError(f"invalid confidence {row.confidence!r}")
    priority = row.review_priority or legacy_priority(row.classification)
    if priority not in PRIORITIES:
        raise ExportError(f"invalid review priority {priority!r}")
    return {
        "signature_id": row.signature_id,
        "review_priority": priority,
        "endpoint": f"{row.method} {row.endpoint_template}",
        "classification": row.classification,
        "confidence": row.confidence,
        "occurrence_count": row.occurrence_count,
        "diff_summary": _guard(row.diff_summary),
        "redacted_evidence": _guard(row.redacted_evidence),
        "limitations": _guard(row.limitations),
    }


def _priority(r: Record) -> tuple[int, int, int, int, str]:
    return (
        rank(r["review_priority"]),
        CLASSIFICATIONS.index(r["classification"]),
        CONFIDENCES.index(r["confidence"]),
        -r["occurrence_count"],
        r["signature_id"],
    )


def build_records(rows: Sequence[AnomalyRow], include_reviewed: bool = False) -> list[Record]:
    recs = [to_record(r) for r in rows if include_reviewed or not r.reviewed]
    return sorted(recs, key=_priority)


def _item_size(r: Record) -> int:
    return len(json.dumps(r, ensure_ascii=False))


def _shrink(r: Record, orig: Record, over: int, field: str) -> int:
    """Cut `field` (always from its original text) by about `over` chars; return chars saved."""
    if over <= 0:
        return 0
    before = _item_size(r)
    target = max(0, len(r[field]) - over)
    shorter = truncate_text(orig[field], target)
    if len(shorter) >= len(r[field]):
        return 0
    r[field] = shorter
    return before - _item_size(r)


def _fit_into(r: Record, orig: Record, size: Callable[[], int], limit: int) -> bool:
    """Shrink fields in priority order until size() <= limit. True if it fits."""
    for field in TRUNCATION_ORDER:
        for _ in range(4):  # JSON escaping / markdown framing can make one pass short
            over = size() - limit
            if over <= 0:
                return True
            if _shrink(r, orig, over, field) <= 0:
                break
    return size() <= limit


def fit_item(r: Record, per_item_budget: int) -> Record:
    out = dict(r)
    _fit_into(out, r, lambda: _item_size(out), per_item_budget)
    return out


Renderer = Callable[[list[Record], int], str]


def fit_report(records: list[Record], budget: int, per_item_budget: int, render: Renderer) -> str:
    recs = [fit_item(r, per_item_budget) for r in records]
    omitted = 0

    def size() -> int:
        return len(render(recs, omitted))

    # Report level: evidence of every record first (lowest priority record first),
    # then summaries, then limitations.
    for field in TRUNCATION_ORDER:
        for r, orig in reversed(list(zip(recs, records, strict=True))):
            for _ in range(4):
                over = size() - budget
                if over <= 0:
                    return render(recs, omitted)
                if _shrink(r, orig, over, field) <= 0:
                    break
    while size() > budget and recs:
        recs.pop()
        omitted += 1
    return render(recs, omitted)


# --- writers -------------------------------------------------------------------------

def render_json(
    project: str, records: list[Record], omitted: int, endpoint_count: int | None,
    matrix: AnyMatrix | None = None, signals: ReviewSignals | None = None,
) -> str:
    doc: dict[str, Any] = {"project": project, "count": len(records), "omitted": omitted}
    if records or matrix is not None or signals is not None:
        doc["review_priority_note"] = PRIORITY_NOTE
    if endpoint_count is not None:
        doc["endpoint_count"] = endpoint_count
    doc["items"] = [{k: r[k] for k in FIELDS} for r in records]
    if matrix is not None:
        doc["boundary_matrix"] = matrix.to_dict()
    if signals is not None:
        doc["review_signals"] = signals.to_dict()
    return json.dumps(doc, ensure_ascii=False, indent=1) + "\n"


def _fence(text: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def render_md(
    project: str, records: list[Record], omitted: int, endpoint_count: int | None,
    matrix: AnyMatrix | None = None, signals: ReviewSignals | None = None,
) -> str:
    lines = [f"# TrafficDiff report: {project}", ""]
    meta = f"{len(records)} findings"
    if endpoint_count is not None:
        meta += f", {endpoint_count} endpoints"
    if omitted:
        meta += f", {omitted} omitted (budget)"
    lines += [meta, "", "Passive observations only; nothing here is a confirmed vulnerability.", ""]
    if records or matrix is not None or signals is not None:
        lines[-1:] = [f"Records are sorted by Review Priority (R0 first). {PRIORITY_NOTE}", ""]
    for r in records:
        ev = r["redacted_evidence"]
        fence = _fence(ev)
        lines += [
            f"## {r['endpoint']}",
            "",
            f"- signature_id: `{r['signature_id']}`",
            f"- review_priority: {r['review_priority']}",
            f"- classification: {r['classification']}",
            f"- confidence: {r['confidence']}",
            f"- occurrence_count: {r['occurrence_count']}",
            f"- diff_summary: {r['diff_summary']}",
            f"- limitations: {r['limitations']}",
            "",
            fence,
            ev,
            fence,
            "",
        ]
    if isinstance(matrix, RoleMatrix):
        lines.append(render_role_matrix_md(matrix, heading="##"))
    elif matrix is not None:
        lines.append(render_matrix_md(matrix, heading="##"))
    if signals is not None:
        lines.append(_guard(render_signals_md(signals, heading="##")))
    return "\n".join(lines)


def export_report(
    rows: Sequence[AnomalyRow],
    project: str,
    fmt: Format,
    budget: int = DEFAULT_BUDGET,
    per_item_budget: int = DEFAULT_PER_ITEM_BUDGET,
    include_reviewed: bool = False,
    endpoint_count: int | None = None,
    matrix: AnyMatrix | None = None,
    signals: ReviewSignals | None = None,
) -> str:
    if budget <= 0 or per_item_budget <= 0:
        raise ExportError("budgets must be positive")
    if fmt not in ("md", "json"):
        raise ExportError(f"unknown format {fmt!r}")
    base = render_json if fmt == "json" else render_md
    if matrix is not None:
        matrix = fit_matrix(
            matrix, int(budget * MATRIX_BUDGET_SHARE),
            lambda m: len(base(project, [], 0, endpoint_count, m)) - len(base(project, [], 0, endpoint_count)),
        )

    if signals is not None and len(signals):
        fitted = matrix
        signals = fit_signals(
            signals, int(budget * SIGNALS_BUDGET_SHARE),
            lambda sg: len(base(project, [], 0, endpoint_count, fitted, sg))
            - len(base(project, [], 0, endpoint_count, fitted)),
        )
    else:
        signals = None

    def render(recs: list[Record], omitted: int) -> str:
        return base(project, recs, omitted, endpoint_count, matrix, signals)

    return fit_report(build_records(rows, include_reviewed), budget, min(per_item_budget, budget), render)


def _keep(matrix: AnyMatrix, n: int) -> AnyMatrix:
    return keep_role_rows(matrix, n) if isinstance(matrix, RoleMatrix) else keep_rows(matrix, n)


def _matrix_len(matrix: AnyMatrix) -> int:
    return len(matrix.rows) + (len(matrix.resources) if isinstance(matrix, RoleMatrix) else 0)


def fit_matrix(matrix: AnyMatrix, cap: int, size: Callable[[Any], int]) -> AnyMatrix | None:
    """Largest row prefix (by priority) whose section fits `cap` chars; None if none fits."""
    lo, hi = 0, _matrix_len(matrix)
    if size(_keep(matrix, 0)) > cap:
        return None
    while lo < hi:  # section size grows with rows kept: binary search the largest fit
        mid = (lo + hi + 1) // 2
        if size(_keep(matrix, mid)) <= cap:
            lo = mid
        else:
            hi = mid - 1
    return _keep(matrix, lo)


def fit_signals(
    signals: ReviewSignals, cap: int, size: Callable[[ReviewSignals], int]
) -> ReviewSignals | None:
    """Largest signal prefix (by priority) whose section fits `cap` chars; None if none fits."""
    if size(keep_signals(signals, 0)) > cap:
        return None
    lo, hi = 0, len(signals)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if size(keep_signals(signals, mid)) <= cap:
            lo = mid
        else:
            hi = mid - 1
    return keep_signals(signals, lo)


def write_report(text: str, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="\n")
    return p
