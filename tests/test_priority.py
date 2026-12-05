"""Deterministic Review Priority (R0-R3): ordering of analyst attention, never severity."""

import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from trafficdiff.cli import EXIT_OK, app
from trafficdiff.config import DEFAULT_SENSITIVE_FIELDS
from trafficdiff.dedup import to_anomaly
from trafficdiff.differ import diff_roles
from trafficdiff.exporter import ExportError, export_report
from trafficdiff.importer import CapturedExchange
from trafficdiff.observations import PassiveObservation
from trafficdiff.priority import (
    PRIORITIES,
    PRIORITY_NOTE,
    finding_priority,
    is_unauthenticated,
    leaf,
    normalized_fields,
    rank,
)
from trafficdiff.signals import IdentifierOverlap, MassAssignmentCandidate, ReviewSignals, keep_signals
from trafficdiff.storage import AnomalyRow

ROOT = Path(__file__).resolve().parent.parent
SENSITIVE = normalized_fields(DEFAULT_SENSITIVE_FIELDS)
FORBIDDEN = re.compile(r"(?i)\bP[1-4]\b|\bseverity:|\bcritical\b|idor confirmed|\bvulnerable\b|exploitable")
runner = CliRunner()


def _ex(body: Any, status: int = 200, path: str = "/api/users/1") -> CapturedExchange:
    return CapturedExchange(
        method="GET", url=f"https://api.target.com{path}", host="api.target.com", path=path, query_keys=(),
        status_code=status, request_headers=(), response_headers=(), response_mime="application/json",
        response_body=json.dumps(body),
    )


def _priority(a: Any, b: Any, sa: int = 200, sb: int = 200) -> str:
    (d,) = diff_roles([_ex(a, sa)], [_ex(b, sb)])
    return to_anomaly(d, "A", "B").review_priority or ""


# --- primitives --------------------------------------------------------------------------------

def test_rank_and_note() -> None:
    assert [rank(p) for p in PRIORITIES] == [0, 1, 2, 3] and rank("P1") == 4
    assert "NOT a vulnerability severity rating" in PRIORITY_NOTE


@pytest.mark.parametrize(("path", "leaf_name"), [
    ("$.user.isAdmin", "isadmin"), ("$.items[].e_mail", "email"), ("$", ""), ("$.a[]", "a"),
])
def test_leaf(path: str, leaf_name: str) -> None:
    assert leaf(path) == leaf_name


@pytest.mark.parametrize(("role", "unauth"), [
    ("unauth", True), ("Unauth", True), ("logged_out", True), ("anonymous", True),
    ("guest", False), ("admin", False), ("member", False),
])
def test_is_unauthenticated(role: str, unauth: bool) -> None:
    assert is_unauthenticated(role, ("unauth", "logged-out", "anonymous")) is unauth


# --- findings ----------------------------------------------------------------------------------

def test_sensitive_field_presence_on_2xx_is_r0() -> None:
    assert _priority({"id": 1, "email": "[EMAIL]"}, {"id": 2}) == "R0"
    assert _priority({"user": {"isAdmin": False}}, {"user": {}}) == "R0"
    assert _priority({"items": [{"ssn": "x"}]}, {"items": [{"name": "y"}]}) == "R0"


def test_structural_divergence_without_sensitive_field_is_r1() -> None:
    assert _priority({"id": 1, "nickname": "x"}, {"id": 2}) == "R1"
    assert _priority({"error": {"email": "x"}}, {"error": {}}, 403, 403) == "R1"  # 4xx bodies: never R0


def test_value_only_and_cross_status_differences_are_r3() -> None:
    assert _priority({"email": "a"}, {"email": None}) == "R3"  # value only
    assert _priority({"email": "x", "id": 1}, {"error": "denied"}, 200, 403) == "R3"  # different status classes
    (only_a,) = diff_roles([_ex({"a": 1})], [])
    assert to_anomaly(only_a, "A", "B").review_priority == "R3"


def test_custom_sensitive_fields() -> None:
    (d,) = diff_roles([_ex({"internalNote": "x"})], [_ex({})])
    assert to_anomaly(d, "A", "B").review_priority == "R1"
    assert to_anomaly(d, "A", "B", sensitive_fields=["internal_note"]).review_priority == "R0"


def test_finding_priority_is_deterministic() -> None:
    changes = [("$.role", "key_presence", True), ("$.x", "value_changed", False)]
    assert {finding_priority(changes, 200, 200, SENSITIVE) for _ in range(5)} == {
        ("R0", "sensitive field presence differs between auth contexts on 2xx responses")}


# --- export ------------------------------------------------------------------------------------

def _row(sig: str, priority: str | None, classification: str = "structural_anomaly") -> AnomalyRow:
    return AnomalyRow(1, 1, sig, None, "GET", f"h/{sig}", "A", "B", classification, "low", ("k",), ("$.a",),
                      "s", "{}", "l", 1, "t", "t", False, None, priority)


@pytest.mark.parametrize("fmt", ["md", "json"])
def test_export_sorted_by_priority_with_note(fmt: str) -> None:
    rows = [_row("3" * 16, "R3", "informational_observation"), _row("1" * 16, "R1"), _row("0" * 16, "R0"),
            _row("2" * 16, None, "informational_observation")]  # legacy row -> R3
    out = export_report(rows, "p", fmt)  # type: ignore[arg-type]
    assert PRIORITY_NOTE in out and not FORBIDDEN.search(out)
    if fmt == "json":
        doc = json.loads(out)
        assert [i["review_priority"] for i in doc["items"]] == ["R0", "R1", "R3", "R3"]
        assert doc["review_priority_note"] == PRIORITY_NOTE
    else:
        assert out.index("h/0000") < out.index("h/1111") < out.index("h/3333")
        assert "- review_priority: R0" in out


def test_export_rejects_unknown_priority() -> None:
    with pytest.raises(ExportError):
        export_report([_row("a" * 16, "P1")], "p", "json")


def test_tiny_budget_drops_lowest_priority_first() -> None:
    rows = [_row("3" * 16, "R3"), _row("0" * 16, "R0")]
    doc = json.loads(export_report(rows, "p", "json", budget=520, per_item_budget=300))
    assert doc["omitted"] == 1 and doc["items"][0]["review_priority"] == "R0"


# --- signals -----------------------------------------------------------------------------------

def _sig() -> ReviewSignals:
    return ReviewSignals(
        "A", "B",
        (IdentifierOverlap("a" * 12, "uuid", ("GET h/a",), ("GET h/b",), ("$.id",)),),
        (MassAssignmentCandidate("h/f", "$.role", ("GET h/f/{id}",), ("PATCH h/f/{id}",), True),
         MassAssignmentCandidate("h/f", "$.plan", ("GET h/f/{id}",), ("PATCH h/f/{id}",), False)),
        observations=(PassiveObservation("cache_public_on_authenticated_response", "GET h/x", ("A",), "d"),
                      PassiveObservation("cache_missing_private_no_store", "GET h/y", ("A",), "d")),
    )


def test_signal_priorities() -> None:
    s = _sig()
    assert s.overlaps[0].review_priority == "R0"
    assert [c.review_priority for c in s.mass_assignment] == ["R2", "R1"]
    doc = s.to_dict()
    assert doc["review_priority_note"] == PRIORITY_NOTE
    assert doc["cross_role_identifier_overlap"][0]["review_priority"] == "R0"
    assert {d["review_priority"] for d in doc["passive_security_observations"]} == {"R2", "R3"}


def test_keep_signals_keeps_highest_priority_across_groups() -> None:
    kept = keep_signals(_sig(), 3)  # R0 overlap, R1 plan, then R2: mass `role` beats the R2 observation
    assert [o.ref for o in kept.overlaps] == ["a" * 12]
    assert [c.field_path for c in kept.mass_assignment] == ["$.role", "$.plan"]  # own order kept
    assert kept.observations == () and kept.omitted == 2
    kept4 = keep_signals(_sig(), 4)
    assert [o.check for o in kept4.observations] == ["cache_public_on_authenticated_response"]


# --- CLI ---------------------------------------------------------------------------------------

def _entry(path: str, body: Any, status: int = 200) -> dict[str, Any]:
    return {"request": {"method": "GET", "url": f"https://api.target.com{path}", "headers": []},
            "response": {"status": status, "headers": [{"name": "Content-Type", "value": "application/json"}],
                         "content": {"mimeType": "application/json", "text": json.dumps(body)}}}


def test_cli_diff_list_export_show_priority(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    shutil.copy(ROOT / "config.yaml", tmp_path / "config.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    har = lambda es: json.dumps({"log": {"entries": es}})  # noqa: E731
    (tmp_path / "a.har").write_text(har([_entry("/api/me", {"id": 1, "nick": "a"}),
                                         _entry("/api/acct", {"id": 1, "isAdmin": True}),
                                         _entry("/api/ping", {"ok": 1})]))
    (tmp_path / "b.har").write_text(har([_entry("/api/me", {"id": 2}), _entry("/api/acct", {"id": 2}),
                                         _entry("/api/ping", {"ok": 2})]))
    run = lambda *a: runner.invoke(app, list(a))  # noqa: E731
    run("init", "p")
    run("import", "a.har", "-p", "p", "-l", "A")
    run("import", "b.har", "-p", "p", "-l", "B")
    d = run("diff", "-p", "p", "--a", "A", "--b", "B")
    assert d.exit_code == EXIT_OK and PRIORITY_NOTE in d.output
    lines = [ln for ln in d.output.splitlines() if "api.target.com" in ln]
    assert [ln.split()[1] for ln in lines] == ["R0", "R1", "R3"]
    assert "/api/acct" in lines[0] and "/api/me" in lines[1]
    listing = run("list", "-p", "p").output
    assert " R0 " in listing and PRIORITY_NOTE in listing
    run("export", "-p", "p", "-f", "json", "-o", "r.json")
    doc = json.loads((tmp_path / "r.json").read_text())
    assert [i["review_priority"] for i in doc["items"]] == ["R0", "R1", "R3"]
    assert not FORBIDDEN.search((tmp_path / "r.json").read_text())
