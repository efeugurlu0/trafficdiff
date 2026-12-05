import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from trafficdiff.exporter import (
    FIELDS,
    ExportError,
    build_records,
    export_report,
    fit_item,
    to_record,
    truncate_text,
    write_report,
)
from trafficdiff.storage import AnomalyRow

MARK = re.compile(r"\.\.\. \[truncated (\d+) chars\]$")


def _row(**kw: Any) -> AnomalyRow:
    base: dict[str, Any] = dict(
        id=1, project_id=1, signature_id="aaaaaaaaaaaaaaaa", endpoint_id=None, method="GET",
        endpoint_template="api.target.com/api/users/{id}", role_a="A", role_b="B",
        classification="structural_anomaly", confidence="high", anomaly_types=("key_presence",),
        diff_paths=("$.email",), diff_summary="key_presence at $.email (A: present, B: absent)",
        redacted_evidence='{"a":{"status":200},"b":{"status":200}}',
        limitations="Passive; not a confirmed vulnerability.", occurrence_count=1,
        first_seen_at="2026-12-01T00:00:00+00:00", last_seen_at="2026-12-01T00:00:00+00:00",
        reviewed=False, reviewed_at=None,
    )
    base.update(kw)
    return AnomalyRow(**base)


@pytest.fixture
def big_row(fixtures_dir: Path) -> AnomalyRow:
    a = json.loads((fixtures_dir / "budget_truncation.json").read_text())["anomaly"]
    return _row(**{**a, "anomaly_types": tuple(a["anomaly_types"]), "diff_paths": tuple(a["diff_paths"])})


def _protected(rec: dict[str, Any], row: AnomalyRow) -> None:
    assert rec["signature_id"] == row.signature_id
    assert rec["endpoint"] == f"{row.method} {row.endpoint_template}"
    assert rec["classification"] == row.classification
    assert rec["confidence"] == row.confidence
    assert rec["occurrence_count"] == row.occurrence_count


# --- happy path ----------------------------------------------------------------------

def test_json_export_has_exact_fields_and_is_deterministic() -> None:
    rows = [_row(), _row(signature_id="bbbbbbbbbbbbbbbb", classification="informational_observation",
                         confidence="low")]
    out = export_report(rows, "demo", "json", endpoint_count=4)
    assert out == export_report(rows, "demo", "json", endpoint_count=4)
    doc = json.loads(out)
    assert doc["project"] == "demo" and doc["count"] == 2 and doc["omitted"] == 0 and doc["endpoint_count"] == 4
    assert all(tuple(item) == FIELDS for item in doc["items"])
    assert "confirmed vulnerability" not in {i["classification"] for i in doc["items"]}


def test_order_structural_then_confidence_then_occurrences() -> None:
    rows = [
        _row(signature_id="1" * 16, classification="informational_observation", confidence="low", occurrence_count=9),
        _row(signature_id="2" * 16, confidence="medium", occurrence_count=1),
        _row(signature_id="3" * 16, confidence="high", occurrence_count=2),
        _row(signature_id="4" * 16, confidence="high", occurrence_count=5),
    ]
    assert [r["signature_id"][0] for r in build_records(rows)] == ["4", "3", "2", "1"]


def test_markdown_export(tmp_path: Path) -> None:
    out = export_report([_row()], "demo", "md")
    assert out.startswith("# TrafficDiff report: demo")
    assert "## GET api.target.com/api/users/{id}" in out
    assert "- signature_id: `aaaaaaaaaaaaaaaa`" in out and "not a confirmed vulnerability" in out
    p = write_report(out, tmp_path / "out" / "report.md")
    assert p.read_text(encoding="utf-8") == out


def test_reviewed_skipped_unless_included() -> None:
    rows = [_row(), _row(signature_id="b" * 16, reviewed=True, reviewed_at="x")]
    assert json.loads(export_report(rows, "p", "json"))["count"] == 1
    assert json.loads(export_report(rows, "p", "json", include_reviewed=True))["count"] == 2


# --- truncation: security-critical (valid JSON + metadata kept) -----------------------

def test_truncate_text_clean_marker() -> None:
    t = truncate_text("x" * 100, 40)
    m = MARK.search(t)
    assert len(t) <= 40 and m and int(m.group(1)) + t.index("...") == 100
    assert truncate_text("short", 40) == "short"


def test_per_item_budget_truncates_evidence_first(big_row: AnomalyRow) -> None:
    doc = json.loads(export_report([big_row], "p", "json"))  # default per-item 1500
    [item] = doc["items"]
    assert len(json.dumps(item, ensure_ascii=False)) <= 1500
    m = MARK.search(item["redacted_evidence"])
    assert m and item["redacted_evidence"].index("...") + int(m.group(1)) == len(big_row.redacted_evidence)
    assert item["diff_summary"] == big_row.diff_summary  # untouched: evidence cut was enough
    assert item["limitations"] == big_row.limitations
    _protected(item, big_row)


def test_priority_order_summary_then_limitations() -> None:
    rec = to_record(_row(redacted_evidence="e" * 300, diff_summary="s" * 300, limitations="l" * 300))
    out = fit_item(rec, 700)
    assert MARK.search(out["redacted_evidence"]) and len(json.dumps(out)) <= 700
    tighter = fit_item(rec, 450)
    assert MARK.search(tighter["diff_summary"])
    tightest = fit_item(rec, 330)
    assert MARK.search(tightest["limitations"])
    for o in (out, tighter, tightest):
        _protected(o, _row())


@pytest.mark.parametrize("fmt", ["json", "md"])
def test_total_budget_respected(big_row: AnomalyRow, fmt: str) -> None:
    rows = [replace(big_row, signature_id=f"{i:016x}") for i in range(10)]
    out = export_report(rows, "p", fmt, budget=4000)  # type: ignore[arg-type]
    assert len(out) <= 4000
    if fmt == "json":
        doc = json.loads(out)
        assert doc["count"] + doc["omitted"] == 10
        for item in doc["items"]:
            assert len(item["signature_id"]) == 16 and item["occurrence_count"] == 3
            assert item["classification"] == "structural_anomaly" and item["confidence"] == "high"


def test_tiny_budget_omits_whole_records_never_metadata() -> None:
    out = export_report([_row(), _row(signature_id="b" * 16)], "p", "json", budget=150, per_item_budget=150)
    doc = json.loads(out)
    assert len(out) <= 150 and doc["count"] + doc["omitted"] == 2
    for item in doc["items"]:
        assert item["signature_id"] in ("a" * 16, "b" * 16)


# --- edge cases / redaction safety --------------------------------------------------------

def test_empty_report() -> None:
    doc = json.loads(export_report([], "p", "json"))
    assert doc == {"project": "p", "count": 0, "omitted": 0, "items": []}
    assert "0 findings" in export_report([], "p", "md")


def test_markdown_fence_survives_backticks() -> None:
    out = export_report([_row(redacted_evidence="a ``` b")], "p", "md")
    assert "````\na ``` b\n````" in out


def test_leak_guard_on_export() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"
    out = export_report([_row(redacted_evidence=f"{jwt} bob@example.test")], "p", "json")
    assert jwt not in out and "bob@example.test" not in out and "[JWT] [EMAIL]" in out


@pytest.mark.parametrize("kw", [dict(classification="confirmed vulnerability"), dict(confidence="certain")])
def test_invalid_classification_rejected(kw: dict[str, str]) -> None:
    with pytest.raises(ExportError):
        export_report([_row(**kw)], "p", "json")


def test_bad_args_rejected() -> None:
    with pytest.raises(ExportError):
        export_report([], "p", "json", budget=0)
    with pytest.raises(ExportError):
        export_report([], "p", "xml")  # type: ignore[arg-type]
