"""v1.3 `trafficdiff report`: redacted bounty-report drafts for authz (df_ / rp_) and passive (ps_)
findings, Markdown + JSON, --out, usage errors, fail-closed safety check and canary leak checks."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import passive_scenario
from trafficdiff import report as report_mod
from trafficdiff.cli import EXIT_ERROR, EXIT_OK, EXIT_USAGE, app
from trafficdiff.passive import rules as R
from trafficdiff.report_text import AUTHZ, CLASSES
from v1_scenario import IDENTIFIERS, SECRETS, SETUP, FakeTransport, build_workspace, install_fake_replay

runner = CliRunner()
ID = re.compile(r"\b(?:df|rp|ps)_[0-9a-f]{16}\b")
REPLAY = ("replay", "a.har", "-p", "demo", "--source-role", "A", "--as-role", "B", "--allow-active")
SECTIONS = ("# [DRAFT] ", "## Summary", "## Severity / Impact", "Severity: <SET AFTER VERIFICATION>",
            "## Affected Endpoint", "## Evidence (redacted)", "## Steps to Reproduce (manual, safe)", "```sh",
            "curl -sS", "## Remediation", "## References", "CWE-")


def run(*args: str) -> Any:
    return runner.invoke(app, list(args))


def clean(label: str, text: str, extra: tuple[str, ...] = ()) -> None:
    for s in (*SECRETS, *IDENTIFIERS, *passive_scenario.SECRETS, *extra):
        assert s not in text, (label, s)
    assert "eyJ" not in text, label


@pytest.fixture
def authz(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    work = tmp_path / "ws"
    work.mkdir()
    build_workspace(work)
    monkeypatch.chdir(work)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    for args in SETUP:
        assert run(*args).exit_code == EXIT_OK
    for pair in (("A", "B"), ("A", "unauth")):
        assert run("diff", "-p", "demo", "--a", pair[0], "--b", pair[1]).exit_code == EXIT_OK
    yield work


@pytest.fixture
def passive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    work = tmp_path / "ps"
    work.mkdir()
    passive_scenario.build_workspace(work, repeats=2)
    monkeypatch.chdir(work)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    for args in (("init", "demo"), ("import", "a.har", "-p", "demo", "-l", "A")):
        assert run(*args).exit_code == EXIT_OK
    yield work


def _ids(*extra: str) -> list[dict[str, Any]]:
    r = run("export", "-p", "demo", "--profile", "claude", "-f", "json", "--limit", "100", "--min-confidence",
            "low", *extra)
    assert r.exit_code == EXIT_OK, r.output
    return json.loads(r.stdout)["findings"]


def test_every_class_has_text() -> None:
    assert set(CLASSES) == {AUTHZ, *R.PASSIVE_TYPES}
    for key, ct in CLASSES.items():
        assert ct.cwe and ct.steps and ct.remediation and ct.severity and ct.title, key
        text = " ".join((ct.title, ct.impact, ct.severity, ct.remediation, *ct.steps))
        assert "Bearer " not in text and "=" not in text, key  # nothing the redactor would rewrite


def test_report_for_every_diff_finding(authz: Path) -> None:
    findings = [f for f in _ids() if f["finding_id"].startswith("df_")]
    assert findings
    for f in findings:
        r = run("report", f["finding_id"], "-p", "demo")
        assert r.exit_code == EXIT_OK, r.output
        for s in SECTIONS:
            assert s in r.stdout, (f["finding_id"], s)
        assert "| Role | Side | Status |" in r.stdout and "(IDOR / BOLA candidate)" in r.stdout
        assert "**unreviewed**" in r.stdout
        if f["roles"]["compared"] != "unauth":
            assert "<ROLE_" in r.stdout
        clean(f["finding_id"], r.stdout)
        assert set(ID.findall(r.stdout)) == {f["finding_id"]}


def test_report_json_and_out_file(authz: Path) -> None:
    fid = next(f["finding_id"] for f in _ids() if f["finding_id"].startswith("df_"))
    j = run("report", fid, "-p", "demo", "--json")
    assert j.exit_code == EXIT_OK
    data = json.loads(j.stdout)
    assert data["report_version"] == 1 and data["draft"] is True and data["severity"] == "<SET AFTER VERIFICATION>"
    assert data["finding_type"] == "authz" and data["cwe"][0] == "CWE-639" and data["kind"] == "diff"
    assert data["evidence"]["role_comparison"][0]["side"] == "baseline"
    out = authz / "reports" / "draft.md"
    w = run("report", fid, "-p", "demo", "--out", str(out))
    assert w.exit_code == EXIT_OK and f"wrote {out}" in w.output and "verify by hand" in w.output
    body = out.read_text(encoding="utf-8")
    assert body.startswith("# [DRAFT] ")
    clean("file", body)
    clean("json", j.stdout)


def test_report_for_replay_finding_needs_flag(authz: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    install_fake_replay(monkeypatch, FakeTransport())
    assert run(*REPLAY).exit_code == EXIT_OK
    rp = [f["finding_id"] for f in _ids("--include-replay") if f["finding_id"].startswith("rp_")]
    assert rp
    assert run("report", rp[0], "-p", "demo").exit_code == EXIT_USAGE
    r = run("report", rp[0], "-p", "demo", "--include-replay")
    assert r.exit_code == EXIT_OK, r.output
    assert "## Evidence (redacted)" in r.stdout
    clean("replay", r.stdout)


def test_report_for_every_passive_finding(passive: Path) -> None:
    findings = [f for f in _ids() if f["finding_id"].startswith("ps_")]
    assert {f["finding_type"] for f in findings} >= {R.OPEN_REDIRECT, R.SSRF, R.XSS_REFLECTION, R.CORS_MISCONFIG,
                                                      R.DATA_EXPOSURE}
    for f in findings:
        for fmt in ((), ("--json",)):
            r = run("report", f["finding_id"], "-p", "demo", *fmt)
            assert r.exit_code == EXIT_OK, (f, r.output)
            clean(f["finding_id"], r.stdout, passive_scenario_values())
        md = run("report", f["finding_id"], "-p", "demo").stdout
        assert "Value-free evidence:" in md and CLASSES[f["finding_type"]].cwe[0] in md


def passive_scenario_values() -> tuple[str, ...]:
    c = passive_scenario.CANARY
    return (c["redirect_path"], c["webhook_path"], c["reflect"], c["evil_host"], "10.0.0.12")


def test_usage_errors_and_unknown_ids(passive: Path) -> None:
    assert run("report", "nope", "-p", "demo").exit_code == EXIT_USAGE
    r = run("report", "ps_0000000000000000", "-p", "demo")
    assert r.exit_code == EXIT_ERROR and "unknown finding id" in r.output
    assert run("report", "ps_0000000000000000", "-p", "missing").exit_code == EXIT_ERROR


def test_safety_check_fails_closed_and_writes_nothing(passive: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fid = _ids()[0]["finding_id"]
    real = report_mod.render_md
    leak = "ZqP13ReportLeakCanary-4815162342"
    monkeypatch.setattr(report_mod, "render_md", lambda d: real(d) + f"\nleak 4815162342 {leak}\n")
    out = passive / "r.md"
    r = run("report", fid, "-p", "demo", "--out", str(out))
    assert r.exit_code == EXIT_ERROR and "safety check" in r.output and leak not in r.output
    assert not out.exists()
    monkeypatch.setattr(report_mod, "render_md", lambda d: real(d) + "\nAKIAZ7Q2XKPL4MNB8RTY\n")
    r = run("report", fid, "-p", "demo")
    assert r.exit_code == EXIT_ERROR and "AKIA" not in r.output


def test_review_state_and_note_are_shown(passive: Path) -> None:
    fid = _ids()[0]["finding_id"]
    assert run("mark-reviewed", fid, "-p", "demo", "--note", "checked with the owner role").exit_code == EXIT_OK
    md = run("report", fid, "-p", "demo").stdout
    assert "**reviewed**" in md and "## Analyst Note" in md and "checked with the owner role" in md


def test_secret_labels_survive_the_phase_a_text_check() -> None:
    from passive_scenario import redactor
    from trafficdiff.passive.js_miner import SECRET_LABELS, SECRET_PATTERNS

    assert set(SECRET_LABELS) == {p for p, _, _ in SECRET_PATTERNS}
    for label in SECRET_LABELS.values():
        text = f"script contains a {label} pattern (value never stored)"
        assert redactor().redact_text(text) == text, label
