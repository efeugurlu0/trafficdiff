"""Module 8 — dedup: deterministic signature_id hashing and upsert of findings.

signature_id = sha256(f"{method}:{endpoint_template}:{','.join(sorted(diff_paths))}:"
                      f"{','.join(sorted(anomaly_types))}").hexdigest()[:16]   (SPEC 3.6)

Values never enter the signature, so the same structural finding seen in a later
capture or run collapses onto one row: storage bumps `occurrence_count` and
`last_seen_at` (UNIQUE(project_id, signature_id)); first evidence and review
state are kept. Findings that differ in method, endpoint, paths or kinds get
different signatures and are never merged.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from trafficdiff.config import DEFAULT_SENSITIVE_FIELDS
from trafficdiff.differ import DiffableExchange, EndpointDiff
from trafficdiff.inventory import EndpointKey
from trafficdiff.priority import finding_priority, normalized_fields
from trafficdiff.redactor import EMAIL, EMAIL_RE, JWT, JWT_RE
from trafficdiff.storage import AnomalyIn, AnomalyRow, Repository

LIMITATIONS = {
    "structural_anomaly": (
        "Passive structural comparison of one capture per role; values are redacted and "
        "normalized. Needs manual review; not a confirmed vulnerability."
    ),
    "informational_observation": (
        "Passive observation only (status, header, value or endpoint presence difference); "
        "not evidence of an access-control issue on its own."
    ),
}


def compute_signature(
    method: str, endpoint_template: str, diff_paths: Iterable[str], anomaly_types: Iterable[str]
) -> str:
    raw = f"{method}:{endpoint_template}:{','.join(sorted(diff_paths))}:{','.join(sorted(anomaly_types))}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def signature_of(diff: EndpointDiff) -> str:
    return compute_signature(diff.method.upper(), diff.endpoint_template, diff.diff_paths, diff.anomaly_types)


def _side(ex: DiffableExchange | None) -> dict[str, Any] | None:
    if ex is None:
        return None
    body: Any = ex.response_body
    if body:
        try:
            body = json.loads(body)
        except ValueError:
            pass
    return {
        "status": ex.status_code,
        "headers": sorted({n.lower() for n, _ in ex.response_headers}),
        "body": body,
    }


def build_evidence(diff: EndpointDiff, a: DiffableExchange | None, b: DiffableExchange | None) -> str:
    """Compact JSON evidence from already redacted + normalized exchanges.

    A last-line guard re-applies the JWT and email patterns in case an
    unredacted exchange slips through.
    """
    text = json.dumps(
        {"endpoint": f"{diff.method} {diff.endpoint_template}", "a": _side(a), "b": _side(b)},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    return JWT_RE.sub(JWT, EMAIL_RE.sub(EMAIL, text))


def to_anomaly(
    diff: EndpointDiff,
    role_a: str,
    role_b: str,
    redacted_evidence: str = "",
    endpoint_id: int | None = None,
    sensitive_fields: Iterable[str] = DEFAULT_SENSITIVE_FIELDS,
) -> AnomalyIn:
    priority, _reason = finding_priority(
        ((c.path, c.kind, c.structural) for c in diff.changes), diff.status_a, diff.status_b,
        normalized_fields(sensitive_fields),
    )
    return AnomalyIn(
        signature_id=signature_of(diff),
        method=diff.method.upper(),
        endpoint_template=diff.endpoint_template,
        role_a=role_a,
        role_b=role_b,
        classification=diff.classification,
        confidence=diff.confidence,
        anomaly_types=diff.anomaly_types,
        diff_paths=diff.diff_paths,
        diff_summary=diff.diff_summary,
        redacted_evidence=redacted_evidence,
        limitations=LIMITATIONS[diff.classification],
        endpoint_id=endpoint_id,
        review_priority=priority,
    )


@dataclass(frozen=True, slots=True)
class DedupReport:
    rows: tuple[AnomalyRow, ...]  # one per distinct signature touched, in first-seen order
    new: int                      # signatures inserted for the first time
    repeated: int                 # upserts that bumped an existing signature


def record_findings(
    repo: Repository,
    project_id: int,
    findings: Iterable[AnomalyIn],
    now: str | None = None,
) -> DedupReport:
    """Upsert findings; duplicates (same project + signature) bump occurrence_count."""
    touched: dict[str, AnomalyRow] = {}
    new = repeated = 0
    for f in findings:
        existed = f.signature_id in touched or repo.get_anomaly(project_id, f.signature_id) is not None
        row = repo.upsert_anomaly(project_id, f, now=now)
        touched[f.signature_id] = row
        if existed:
            repeated += 1
        else:
            new += 1
    return DedupReport(rows=tuple(touched.values()), new=new, repeated=repeated)


def record_diffs(
    repo: Repository,
    project_id: int,
    diffs: Iterable[EndpointDiff],
    role_a: str,
    role_b: str,
    evidence: Mapping[EndpointKey, str] | None = None,
    endpoint_ids: Mapping[EndpointKey, int] | None = None,
    now: str | None = None,
    sensitive_fields: Iterable[str] = DEFAULT_SENSITIVE_FIELDS,
) -> DedupReport:
    """Convert differ output to anomalies (with Review Priority) and dedup-upsert them in one pass."""
    ev, ids = evidence or {}, endpoint_ids or {}
    fields = tuple(sensitive_fields)
    return record_findings(
        repo,
        project_id,
        (to_anomaly(d, role_a, role_b, ev.get(d.key, ""), ids.get(d.key), fields) for d in diffs),
        now=now,
    )
