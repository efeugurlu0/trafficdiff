"""CLI + end-to-end tests. HAR inputs are synthetic and generated in tmp_path."""

import json
import shutil
import sqlite3
import subprocess
import sys
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from trafficdiff.cli import EXIT_ERROR, EXIT_OK, EXIT_USAGE, app

ROOT = Path(__file__).resolve().parent.parent
JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.c3ludGhldGljLXNpZw"
SECRETS = (JWT, "alice.synthetic@example.test", "sid=s3cr3tSynthetic", "hunter2-synthetic", "synthetic-api-key")
runner = CliRunner()


def _entry(url: str, body: Any, status: int = 200, req_headers: list[tuple[str, str]] | None = None,
           resp_headers: list[tuple[str, str]] | None = None) -> dict[str, Any]:
    hdr = lambda pairs: [{"name": n, "value": v} for n, v in pairs]  # noqa: E731
    return {
        "request": {"method": "GET", "url": url, "headers": hdr(req_headers or [])},
        "response": {
            "status": status,
            "headers": hdr([("Content-Type", "application/json"), *(resp_headers or [])]),
            "content": {"mimeType": "application/json", "text": json.dumps(body)},
        },
    }


def _har(path: Path, entries: list[dict[str, Any]]) -> Path:
    path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}), encoding="utf-8")
    return path


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Workspace with the repo config.yaml and two synthetic role HARs."""
    shutil.copy(ROOT / "config.yaml", tmp_path / "config.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    auth = [("Authorization", f"Bearer {JWT}"), ("Cookie", "sid=s3cr3tSynthetic"), ("X-API-Key", "synthetic-api-key")]
    _har(tmp_path / "a.har", [
        _entry("https://api.target.com/api/users/1", {
            "id": 1, "email": "alice.synthetic@example.test", "password": "hunter2-synthetic",
            "token": JWT, "updated_at": "2026-12-05T10:00:00Z",
            "orders": [{"id": 10, "total": 5, "owner": "x"}],
        }, req_headers=auth, resp_headers=[("Set-Cookie", "sid=s3cr3tSynthetic"), ("Date", "x")]),
        _entry("https://api.target.com/api/items?page=1", {"items": [{"id": i} for i in range(10)]}),
        _entry("https://api.target.com/api/admin/stats", {"users": 3}),
        _entry("https://evil.com/steal", {"x": 1}),                     # out of scope
        _entry("https://target.com.evil.com/api/users/1", {"x": 1}),    # suffix attack
    ])
    _har(tmp_path / "b.har", [
        _entry("https://api.target.com/api/users/2", {
            "id": 2, "updated_at": "2026-12-06T11:00:00Z",
            "orders": [{"id": 20}],
        }, req_headers=auth, resp_headers=[("Date", "y")]),
        _entry("https://api.target.com/api/items?page=2", {"items": [{"id": i} for i in range(25)]}),
        _entry("https://api.target.com/api/admin/stats", {"users": 0}, status=403),
    ])
    return tmp_path


def run(*args: str) -> Any:
    return runner.invoke(app, list(args))


def _setup(ws: Path) -> None:
    assert run("init", "demo").exit_code == EXIT_OK
    assert run("import", "har", "a.har", "--project", "demo", "--label", "A").exit_code == EXIT_OK
    assert run("import", "har", "b.har", "--project", "demo", "--label", "B").exit_code == EXIT_OK


# --- end-to-end -------------------------------------------------------------------------

def test_full_workflow(ws: Path) -> None:
    assert run("init", "demo").exit_code == EXIT_OK
    r = run("import", "har", "a.har", "--project", "demo", "--label", "A")
    assert r.exit_code == EXIT_OK and "imported 3 exchanges" in r.output and "skipped 2 out of scope" in r.output
    assert run("import", "har", "b.har", "-p", "demo", "-l", "B").exit_code == EXIT_OK

    inv = run("inventory", "--project", "demo")
    assert inv.exit_code == EXIT_OK and "api.target.com/api/users/{id}" in inv.output
    assert "3 endpoints" in inv.output  # users/{id}, items?page, admin/stats

    d = run("diff", "--project", "demo", "--a", "A", "--b", "B")
    assert d.exit_code == EXIT_OK, d.output
    assert "2 findings (1 structural, 1 informational); 2 new, 0 repeated" in d.output

    out = ws / "report.json"
    e = run("export", "--project", "demo", "--format", "json", "--budget", "8000", "-o", str(out))
    assert e.exit_code == EXIT_OK
    report = json.loads(out.read_text())
    assert len(out.read_text()) <= 8000 and report["count"] == 2 and report["endpoint_count"] == 3
    by_ep = {i["endpoint"]: i for i in report["items"]}
    users = by_ep["GET api.target.com/api/users/{id}"]
    assert users["classification"] == "structural_anomaly" and users["confidence"] == "high"
    for path in ("$.email", "$.orders[].owner", "$.password", "$.token"):
        assert path in users["diff_summary"]
    assert "updated_at" not in users["diff_summary"]  # normalized timestamps -> no noise
    assert "GET api.target.com/api/items" not in by_ep  # pagination 10 vs 25, same schema: no finding
    stats = by_ep["GET api.target.com/api/admin/stats"]  # 200 vs 403 + value change: never structural
    assert stats["classification"] == "informational_observation" and "status_code" in stats["diff_summary"]


def test_no_secret_reaches_disk(ws: Path) -> None:
    """Security-critical: Phase A runs before SQLite; nothing raw in DB or reports."""
    _setup(ws)
    assert run("diff", "-p", "demo", "--a", "A", "--b", "B").exit_code == EXIT_OK
    assert run("export", "-p", "demo", "-f", "md", "-o", "r.md").exit_code == EXIT_OK
    assert run("export", "-p", "demo", "-f", "json", "-o", "r.json").exit_code == EXIT_OK
    conn = sqlite3.connect(ws / ".trafficdiff" / "trafficdiff.db")
    dump = "\n".join(conn.iterdump())
    conn.close()
    for blob in (dump, (ws / "r.md").read_text(), (ws / "r.json").read_text()):
        for secret in SECRETS:
            assert secret not in blob, secret
    assert "[COOKIE]" in dump and "[REDACTED]" in dump and "evil.com" not in dump


def test_rerun_diff_dedups_and_review_flow(ws: Path) -> None:
    _setup(ws)
    run("diff", "-p", "demo", "--a", "A", "--b", "B")
    again = run("diff", "-p", "demo", "--a", "A", "--b", "B")
    assert "0 new, 2 repeated" in again.output and " x2 " in again.output

    listing = run("list", "--project", "demo", "--unreviewed")
    sig = listing.output.split()[0]
    assert len(sig) == 16 and "2 findings" in listing.output

    assert run("mark-reviewed", sig, "--project", "demo").exit_code == EXIT_OK
    assert "1 findings" in run("list", "-p", "demo", "--unreviewed").output
    assert "2 findings" in run("list", "-p", "demo").output

    run("export", "-p", "demo", "-f", "json", "-o", "r.json")
    assert json.loads((ws / "r.json").read_text())["count"] == 1
    run("export", "-p", "demo", "-f", "json", "-o", "r.json", "--include-reviewed")
    assert json.loads((ws / "r.json").read_text())["count"] == 2


def test_endpoint_filter_and_default_export_path(ws: Path) -> None:
    _setup(ws)
    d = run("diff", "-p", "demo", "--a", "A", "--b", "B", "--endpoint", "/api/users/{id}")
    assert "1 findings (1 structural, 0 informational)" in d.output
    e = run("export", "-p", "demo", "-f", "md")
    assert e.exit_code == EXIT_OK
    md = (ws / ".trafficdiff" / "exports" / "demo.md").read_text()
    assert md.startswith("# TrafficDiff report: demo")


def test_small_budget_keeps_valid_json(ws: Path) -> None:
    _setup(ws)
    run("diff", "-p", "demo", "--a", "A", "--b", "B")
    assert run("export", "-p", "demo", "-f", "json", "--budget", "900", "-o", "s.json").exit_code == EXIT_OK
    text = (ws / "s.json").read_text()
    doc = json.loads(text)
    assert len(text) <= 900 and doc["count"] + doc["omitted"] == 2


# --- errors & exit codes -------------------------------------------------------------------

def test_unknown_project_exit_1(ws: Path) -> None:
    r = run("inventory", "--project", "nope")
    assert r.exit_code == EXIT_ERROR and "unknown project" in r.output


def test_duplicate_init_exit_1(ws: Path) -> None:
    run("init", "demo")
    assert run("init", "demo").exit_code == EXIT_ERROR


def test_bad_har_exit_1(ws: Path) -> None:
    run("init", "demo")
    (ws / "bad.har").write_text("not json")
    r = run("import", "har", "bad.har", "-p", "demo", "-l", "A")
    assert r.exit_code == EXIT_ERROR and "cannot read HAR" in r.output
    assert run("import", "har", "missing.har", "-p", "demo", "-l", "A").exit_code == EXIT_ERROR


def test_corrupted_base64_entry_skipped_not_fatal(ws: Path, fixtures_dir: Path) -> None:
    run("init", "demo")
    r = run("import", "har", str(fixtures_dir / "har_corrupted_base64.har"), "-p", "demo", "-l", "A")
    assert r.exit_code == EXIT_OK and "invalid)" in r.output


def test_diff_without_captures_exit_1(ws: Path) -> None:
    run("init", "demo")
    r = run("diff", "-p", "demo", "--a", "A", "--b", "B")
    assert r.exit_code == EXIT_ERROR and "no captures for label 'A'" in r.output


def test_usage_errors_exit_2(ws: Path) -> None:
    run("init", "demo")
    assert run("diff", "-p", "demo", "--a", "A", "--b", "A").exit_code == EXIT_USAGE
    assert run("export", "-p", "demo", "-f", "xml").exit_code == EXIT_USAGE
    assert run("export", "-p", "demo", "--budget", "0").exit_code == EXIT_USAGE
    assert run("inventory").exit_code == EXIT_USAGE  # missing --project


def test_invalid_or_missing_config_exit_2(ws: Path) -> None:
    assert run("--config", "missing.yaml", "init", "x").exit_code == EXIT_USAGE
    (ws / "bad.yaml").write_text("scope: {allowed_hosts: []}\n")
    r = run("-c", "bad.yaml", "init", "x")
    assert r.exit_code == EXIT_USAGE and "invalid config" in r.output


def test_unknown_signature_exit_1(ws: Path) -> None:
    run("init", "demo")
    assert run("mark-reviewed", "0" * 16, "-p", "demo").exit_code == EXIT_ERROR


# --- entry point --------------------------------------------------------------------------------

def test_console_script_registered() -> None:
    [ep] = [e for e in entry_points(group="console_scripts") if e.name == "trafficdiff"]
    assert ep.value == "trafficdiff.cli:app" and ep.load() is app


def test_module_runs_as_subprocess(ws: Path) -> None:
    proc = subprocess.run([sys.executable, "-m", "trafficdiff.cli", "--version"],
                          capture_output=True, text=True, check=False)
    assert proc.returncode == 0 and proc.stdout.strip() == "1.3.0"
