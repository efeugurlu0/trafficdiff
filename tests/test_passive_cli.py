"""v1.2 passive findings in the analyst workflow: status -> export --profile claude -> show -> mark-reviewed,
category / confidence filters, compact output, and zero-leak of every canary."""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from passive_scenario import CANARY, LONG_JWT, SECRETS, build_workspace
from trafficdiff.briefing import PASSIVE_SHARE, pick
from trafficdiff.cli import EXIT_OK, EXIT_USAGE, app
from trafficdiff.findings import Finding

runner = CliRunner()
PS = re.compile(r"\bps_[0-9a-f]{16}\b")
# values that are not secrets (they are part of the stored, redacted URL as in v1.1) but must never be in facts
VALUES = (CANARY["redirect_path"], CANARY["webhook_path"], CANARY["reflect"], CANARY["evil_host"], "10.0.0.12")


def run(*args: str) -> Any:
    return runner.invoke(app, list(args))


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    work = tmp_path / "ws"
    work.mkdir()
    build_workspace(work, repeats=3)
    monkeypatch.chdir(work)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    for args in (("init", "demo"), ("import", "a.har", "-p", "demo", "-l", "A")):
        r = run(*args)
        assert r.exit_code == EXIT_OK, r.output
    yield work


def _clean(label: str, text: str, values: bool = True) -> None:
    leaked = [s for s in SECRETS if s in text]
    assert not leaked, f"secrets leaked into {label}: {leaked}"
    assert "eyJ" not in text, label
    if values:
        assert not [v for v in VALUES if v in text], label


def _status(*extra: str) -> dict[str, Any]:
    r = run("status", "-p", "demo", "--json", *extra)
    assert r.exit_code == EXIT_OK, r.output
    return json.loads(r.stdout)


def _brief(*extra: str) -> dict[str, Any]:
    r = run("export", "-p", "demo", "--profile", "claude", "-f", "json", *extra)
    assert r.exit_code == EXIT_OK, r.output
    return json.loads(r.stdout)


def test_status_counts_by_category(ws: Path) -> None:
    st = _status()
    cats = st["by_category"]
    assert set(cats) == {"authz", "ssrf", "xss", "cors", "exposure"}
    assert cats["ssrf"]["total"] == 2 and cats["xss"]["total"] == 2 and cats["cors"]["total"] == 3
    assert st["passive"]["min_confidence"] == "medium" and st["passive"]["captures_without_facts"] == 0
    assert st["top_unreviewed"] == []  # passive findings never reach R0/R1
    assert all(f.startswith("ps_") for f in PS.findall(json.dumps(st)))
    text = run("status", "-p", "demo").stdout
    assert "categories (total/unreviewed):" in text and len(text) < 2000
    _clean("status", text)
    _clean("status json", json.dumps(st))


def test_dedup_three_repeats_one_finding_each(ws: Path) -> None:
    brief = _brief("--min-confidence", "low", "--limit", "100")
    ids = [f["finding_id"] for f in brief["findings"]]
    assert len(ids) == len(set(ids))
    redirect = [f for f in brief["findings"] if f["finding_type"] == "open_redirect_candidate"]
    assert len(redirect) == 1 and redirect[0]["occurrences"] == 3 and redirect[0]["confidence"] == "high"


def test_category_filter_and_authz_view(ws: Path) -> None:
    only = _brief("--category", "xss")
    assert {f["category"] for f in only["findings"]} == {"xss"} and only["filters"]["category"] == "xss"
    assert _brief("--category", "ssrf,cors")["totals"]["matched"] == 5
    authz = _status("--category", "authz")
    assert "passive" not in authz and authz["findings"]["total"] == 0  # exactly the v1.1 view
    r = run("status", "-p", "demo", "--category", "bogus")
    assert r.exit_code == EXIT_USAGE and "--category" in r.output
    r = run("export", "-p", "demo", "--category", "xss")
    assert r.exit_code == EXIT_USAGE  # legacy export has no categories


def test_min_confidence_hides_low_by_default(ws: Path) -> None:
    default = _brief()
    low = _brief("--min-confidence", "low")
    high = _brief("--min-confidence", "high")
    assert low["totals"]["matched"] >= default["totals"]["matched"] >= high["totals"]["matched"]
    assert {f["confidence"] for f in high["findings"]} == {"high"}
    assert {f["confidence"] for f in default["findings"]} <= {"high", "medium"}
    assert run("status", "-p", "demo", "--min-confidence", "nope").exit_code == EXIT_USAGE


def test_compact_claude_record(ws: Path) -> None:
    brief = _brief()
    rec = next(f for f in brief["findings"] if f["finding_type"] == "xss_reflection")
    assert set(rec) == {"finding_id", "review_priority", "kind", "category", "finding_type", "confidence", "method",
                        "endpoint", "name", "detail", "roles", "occurrences", "reviewed", "note", "verify"}
    assert rec["name"] == "query:q" and "CSP: permissive (unsafe_inline)" in rec["detail"]
    md = run("export", "-p", "demo", "--profile", "claude").stdout
    assert "```sh" not in md.split("xss_reflection")[1].split("##")[0]  # passive records carry no curl
    _clean("claude md", md)
    _clean("claude json", json.dumps(brief))


def test_show_passive_finding(ws: Path) -> None:
    brief = _brief()
    fid = next(f["finding_id"] for f in brief["findings"] if f["finding_type"] == "ssrf_candidate")
    r = run("show", fid, "-p", "demo", "--json")
    assert r.exit_code == EXIT_OK, r.output
    d = json.loads(r.stdout)
    assert d["kind"] == "passive" and d["evidence"]["host_relation"] == ["private_ip"]
    assert d["verification_template"]["curl"].startswith("curl ")
    text = run("show", fid, "-p", "demo").stdout
    assert "type: ssrf_candidate (ssrf); confidence: high" in text and "evidence (value-free):" in text
    for out in (text, r.stdout):
        _clean("show", out, values=False)  # the curl template names the stored URL, as in v1.1
        assert "10.0.0.12" not in out and CANARY["webhook_path"] not in out  # request bodies are never stored


def test_mark_reviewed_passive_by_category_and_id(ws: Path) -> None:
    before = _status()["findings"]["unreviewed"]
    dry = run("mark-reviewed", "-p", "demo", "--category", "exposure", "--dry-run")
    assert dry.exit_code == EXIT_OK and "nothing written" in dry.stdout
    ids = sorted(set(PS.findall(dry.stdout)))
    assert ids and _status()["findings"]["unreviewed"] == before
    r = run("mark-reviewed", "-p", "demo", "--category", "exposure", "--note", f"seen; api_key={CANARY['secret_value']}")
    assert r.exit_code == EXIT_OK and sorted(set(PS.findall(r.stdout))) == ids
    assert _status()["findings"]["unreviewed"] == before - len(ids)
    again = run("mark-reviewed", "-p", "demo", "--category", "exposure")
    assert "changed 0 " in again.stdout
    assert all(f["reviewed"] for f in _brief("--category", "exposure")["findings"])
    assert _brief("--category", "exposure", "--unreviewed-only")["findings"] == []
    one = _brief("--category", "ssrf")["findings"][0]["finding_id"]
    assert run("mark-reviewed", one, "-p", "demo").exit_code == EXIT_OK
    shown = json.loads(run("show", one, "-p", "demo", "--json").stdout)
    assert shown["review"]["reviewed"] is True
    db = Path(".trafficdiff/trafficdiff.db").read_bytes()
    assert CANARY["secret_value"].encode() not in db


def test_ids_stable_across_reimport(ws: Path) -> None:
    first = sorted(f["finding_id"] for f in _brief("--min-confidence", "low", "--limit", "100")["findings"])
    assert run("import", "a.har", "-p", "demo", "-l", "B").exit_code == EXIT_OK
    second = _brief("--min-confidence", "low", "--limit", "100")["findings"]
    assert sorted(f["finding_id"] for f in second) == first
    assert any(f["roles"] == ["A", "B"] for f in second)


def test_disabled_engine_restores_v11_output(ws: Path) -> None:
    import yaml
    cfg = yaml.safe_load(Path("config.yaml").read_text(encoding="utf-8"))
    cfg["passive"] = {"enabled": False}
    Path("config.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    st = _status()
    assert "passive" not in st and "by_category" not in st and st["findings"]["total"] == 0


def test_no_canary_in_sqlite_facts_or_any_output(ws: Path) -> None:
    conn = sqlite3.connect(".trafficdiff/trafficdiff.db")
    facts = " ".join(r[0] for r in conn.execute("SELECT passive_facts FROM captures"))
    conn.close()
    assert facts.count("{") > 5
    for v in (*CANARY.values(), LONG_JWT, "10.0.0.12", "password_hash\":\""):
        assert v not in facts, v
    raw = b"".join(p.read_bytes() for p in Path(".trafficdiff").glob("trafficdiff.db*"))
    for s in SECRETS:
        assert s.encode() not in raw, s
    outs = [run("status", "-p", "demo").stdout, run("status", "-p", "demo", "--json").stdout,
            run("export", "-p", "demo", "--profile", "claude", "--min-confidence", "low", "--limit", "100").stdout,
            run("export", "-p", "demo", "--profile", "claude", "-f", "json", "--min-confidence", "low").stdout]
    for out in outs:
        _clean("output", out)


def _f(i: int, kind: str) -> Finding:
    return Finding(finding_id=f"x{i}", kind=kind, review_priority="R2", method="GET", endpoint="h/x",
                   baseline_role="A", compared_role="B", classification="c", confidence="high", signal_types=(),
                   diff_paths=(), baseline_status=None, compared_status=None, occurrence_count=1, reviewed=False,
                   reviewed_at=None, note=None, tags=())


def test_passive_share_of_claude_slots() -> None:
    sel = [_f(i, "passive") for i in range(30)] + [_f(100 + i, "diff") for i in range(30)]
    shown, rest = pick(sel, 20)
    assert sum(f.kind == "passive" for f in shown) == int(20 * PASSIVE_SHARE) == 8
    assert len(shown) == 20 and len(rest) == 40
    # with few authz findings, passive findings may use the free slots
    shown, _ = pick([_f(i, "passive") for i in range(30)] + [_f(100, "diff")], 20)
    assert len(shown) == 20 and sum(f.kind == "diff" for f in shown) == 1
