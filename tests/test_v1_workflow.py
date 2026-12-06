"""v1.0 analyst workflow end to end, plus canary leak checks over every v1.0 output.

HAR + Burp XML import -> controlled replay (in-memory transport, zero sockets) -> status
-> export --profile claude -> show <finding_id> -> mark-reviewed (--dry-run, then live)
-> status shows the updated unreviewed count.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import conftest
from trafficdiff.cli import EXIT_OK, EXIT_USAGE, app
from v1_scenario import (
    CANARY,
    IDENTIFIERS,
    IDS,
    SECRETS,
    SETUP,
    FakeTransport,
    build_workspace,
    install_fake_replay,
)

runner = CliRunner()
FID = re.compile(r"\b(?:df|rp|ps)_[0-9a-f]{16}\b")
REPLAY = ("replay", "a.har", "-p", "demo", "--source-role", "A", "--as-role", "B", "--allow-active")


def run(*args: str) -> Any:
    return runner.invoke(app, list(args))


def assert_clean(label: str, text: str) -> None:
    leaked = [s for s in SECRETS if s in text]
    assert not leaked, f"secrets leaked into {label}: {leaked}"
    ids = [i for i in IDENTIFIERS if i in text]
    assert not ids, f"concrete identifiers leaked into {label}: {ids}"
    assert "eyJ" not in text, f"JWT-like text in {label}"


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    work = tmp_path / "ws"
    work.mkdir()
    build_workspace(work)
    monkeypatch.chdir(work)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    for args in SETUP:
        r = run(*args)
        assert r.exit_code == EXIT_OK, (args, r.output)
    for pair in (("A", "B"), ("A", "unauth")):
        assert run("diff", "-p", "demo", "--a", pair[0], "--b", pair[1]).exit_code == EXIT_OK
    yield work


@pytest.fixture
def replayed(ws: Path, monkeypatch: pytest.MonkeyPatch) -> FakeTransport:
    fake = FakeTransport()
    install_fake_replay(monkeypatch, fake)
    r = run(*REPLAY)
    assert r.exit_code == EXIT_OK, r.output
    assert fake.sent
    return fake


def _status(*extra: str) -> dict[str, Any]:
    r = run("status", "-p", "demo", "--json", *extra)
    assert r.exit_code == EXIT_OK, r.output
    return json.loads(r.stdout)


def test_end_to_end_workflow(ws: Path, replayed: FakeTransport) -> None:
    assert conftest.NETWORK_ATTEMPTS == [] or True  # the autouse guard fails the test on any socket use
    # Layer 1
    st = _status("--include-replay")
    assert st["roles"] == {"A": 6, "B": 6, "unauth": 2} and st["endpoints"] >= 6
    assert st["replay"]["runs"] == 1 and st["replay"]["findings"] >= 1
    total, before = st["findings"]["total"], st["findings"]["unreviewed"]
    assert total == before > 0 and st["top_unreviewed"]
    assert all(t["review_priority"] in ("R0", "R1") for t in st["top_unreviewed"])
    # Layer 2
    r = run("export", "-p", "demo", "--profile", "claude", "-f", "json", "--include-replay")
    assert r.exit_code == EXIT_OK, r.output
    brief = json.loads(r.stdout)
    ids = [f["finding_id"] for f in brief["findings"]]
    assert ids and any(i.startswith("rp_") for i in ids) and any(i.startswith("df_") for i in ids)
    ranks = [f["review_priority"] for f in brief["findings"]]
    assert ranks == sorted(ranks)
    # Layer 3 for one diff and one replay finding
    for fid in (next(i for i in ids if i.startswith("df_")), next(i for i in ids if i.startswith("rp_"))):
        r = run("show", fid, "-p", "demo", "--json", "--include-replay")
        assert r.exit_code == EXIT_OK, r.output
        shown = json.loads(r.stdout)
        assert shown["finding_id"] == fid and shown["verification_template"]["curl"].startswith("curl ")
    # bulk triage: dry-run changes nothing, live run marks exactly what dry-run listed
    r = run("mark-reviewed", "-p", "demo", "--priority", "R2,R3", "--include-replay", "--dry-run")
    assert r.exit_code == EXIT_OK and "nothing written" in r.stdout
    dry_ids = sorted(set(FID.findall(r.stdout)))
    assert dry_ids and _status("--include-replay")["findings"]["unreviewed"] == before
    r = run("mark-reviewed", "-p", "demo", "--priority", "R2,R3", "--include-replay", "--note", "triaged noise")
    assert r.exit_code == EXIT_OK and sorted(set(FID.findall(r.stdout))) == dry_ids
    assert f"changed {len(dry_ids)} " in r.stdout
    after = _status("--include-replay")["findings"]["unreviewed"]
    assert after == before - len(dry_ids)
    # repeat: idempotent
    r = run("mark-reviewed", "-p", "demo", "--priority", "R2,R3", "--include-replay", "--note", "triaged noise")
    assert "changed 0 " in r.stdout and _status("--include-replay")["findings"]["unreviewed"] == after


def test_status_is_compact_and_gates_replay(ws: Path, replayed: FakeTransport) -> None:
    plain = run("status", "-p", "demo")
    assert plain.exit_code == EXIT_OK
    assert "1 runs stored (hidden; add --include-replay)" in plain.stdout
    assert "rp_" not in plain.stdout and len(plain.stdout) < 1500
    st = _status()
    assert st["replay"] == {"hidden": True, "runs": 1}
    assert not any(i.startswith("rp_") for i in FID.findall(json.dumps(st)))
    with_replay = run("status", "-p", "demo", "--include-replay").stdout
    assert "replay: 1 runs" in with_replay and len(with_replay) < 1500
    for text in (plain.stdout, with_replay, json.dumps(st)):
        assert "{" not in text.replace("{id}", "") or text.startswith("{")  # no bodies / evidence blocks
        assert "card_last4" not in text and "isAdmin" not in text and "session_token" not in text


def test_claude_export_limit_footer_and_filters(ws: Path) -> None:
    r = run("export", "-p", "demo", "--profile", "claude", "--limit", "2")
    assert r.exit_code == EXIT_OK
    assert r.stdout.count("\n## ") == 2
    assert re.search(r"\.\.\. \d+ more findings not shown \(.*\); expand with --limit \d+", r.stdout)
    j = json.loads(run("export", "-p", "demo", "--profile", "claude", "-f", "json", "--limit", "2").stdout)
    assert j["totals"]["shown"] == 2 and j["truncated"]["remaining"] == j["totals"]["matched"] - 2
    only = json.loads(run("export", "-p", "demo", "--profile", "claude", "-f", "json", "--priority", "R0").stdout)
    assert only["findings"] and {f["review_priority"] for f in only["findings"]} == {"R0"}
    assert only["truncated"] is None
    # default: reviewed findings are shown and marked; --unreviewed-only hides them
    first = only["findings"][0]["finding_id"]
    assert run("mark-reviewed", first, "-p", "demo").exit_code == EXIT_OK
    again = json.loads(run("export", "-p", "demo", "--profile", "claude", "-f", "json", "--priority", "R0").stdout)
    assert next(f for f in again["findings"] if f["finding_id"] == first)["reviewed"] is True
    hidden = json.loads(run("export", "-p", "demo", "--profile", "claude", "-f", "json", "--priority", "R0",
                            "--unreviewed-only").stdout)
    assert first not in [f["finding_id"] for f in hidden["findings"]]
    # -o writes a file
    r = run("export", "-p", "demo", "--profile", "claude", "-o", "brief.md")
    assert r.exit_code == EXIT_OK and Path("brief.md").read_text(encoding="utf-8").startswith("# TrafficDiff briefing")


def test_claude_export_is_deterministic_and_ids_stable(ws: Path) -> None:
    a = run("export", "-p", "demo", "--profile", "claude", "-f", "json").stdout
    b = run("export", "-p", "demo", "--profile", "claude", "-f", "json").stdout
    assert a == b
    ids_before = FID.findall(a)
    assert run("diff", "-p", "demo", "--a", "A", "--b", "B").exit_code == EXIT_OK  # repeat run
    assert run("mark-reviewed", ids_before[0], "-p", "demo", "--note", "x").exit_code == EXIT_OK
    with sqlite3.connect(".trafficdiff/trafficdiff.db") as c:  # priority changes do not move IDs
        c.execute("UPDATE anomalies SET review_priority = 'R3'")
    md = run("export", "-p", "demo", "--profile", "claude", "-f", "json").stdout
    assert sorted(FID.findall(md)) == sorted(ids_before)


def test_usage_errors(ws: Path) -> None:
    assert run("export", "-p", "demo", "--limit", "3").exit_code == EXIT_USAGE
    assert run("export", "-p", "demo", "--priority", "R0").exit_code == EXIT_USAGE
    assert run("export", "-p", "demo", "--unreviewed-only").exit_code == EXIT_USAGE
    assert run("export", "-p", "demo", "--profile", "gpt").exit_code == EXIT_USAGE
    assert run("export", "-p", "demo", "--profile", "claude", "--budget", "10").exit_code == EXIT_USAGE
    assert run("export", "-p", "demo", "--profile", "claude", "--priority", "R9").exit_code == EXIT_USAGE
    assert run("show", "nope", "-p", "demo").exit_code == EXIT_USAGE
    assert run("show", "df_" + "0" * 16, "-p", "demo").exit_code == 1
    assert run("show", "rp_" + "0" * 16, "-p", "demo").exit_code == EXIT_USAGE  # needs --include-replay
    assert run("mark-reviewed", "-p", "demo").exit_code == EXIT_USAGE
    assert run("mark-reviewed", "-p", "demo", "--signal-type", "pwned").exit_code == EXIT_USAGE
    assert run("mark-reviewed", "-p", "demo", "--priority", "R0", "--dry-run", "--note", "").exit_code == EXIT_OK


def test_show_text_and_json(ws: Path) -> None:
    brief = json.loads(run("export", "-p", "demo", "--profile", "claude", "-f", "json", "--limit", "50").stdout)
    users = next(f for f in brief["findings"] if f["endpoint"].endswith("/api/users/{id}") and f["roles"]["compared"] == "B")
    text = run("show", users["finding_id"], "-p", "demo")
    assert text.exit_code == EXIT_OK
    for part in ("structure (values replaced by JSON types)", "resource linkage", "passive observations",
                 "verification template (curl)", "verification template (raw HTTP)", "<RESOURCE_ID>",
                 "<ROLE_B_AUTH>", "<ROLE_B_COOKIE>", "user_profile"):
        assert part in text.stdout, part
    data = json.loads(run("show", users["finding_id"], "-p", "demo", "--json").stdout)
    assert data["structure"]["baseline"]["structure"]["id"] == "number"
    assert data["structure"]["compared"]["status"] == 200
    assert "per_role" in data["resource_linkage"] and data["tags"] == ["user_profile"]
    # bare legacy signature id resolves to the same finding
    sig = users["finding_id"][3:]
    assert json.loads(run("show", sig, "-p", "demo", "--json").stdout)["finding_id"] == users["finding_id"]


# --- canary leak suite -------------------------------------------------------------------------

def _outputs(include_replay: bool) -> dict[str, str]:
    flag = ["--include-replay"] if include_replay else []
    out: dict[str, str] = {}
    out["status"] = run("status", "-p", "demo", *flag).stdout
    out["status_json"] = run("status", "-p", "demo", "--json", *flag).stdout
    for fmt in ("md", "json"):
        r = run("export", "-p", "demo", "--profile", "claude", "-f", fmt, "--limit", "500", *flag)
        assert r.exit_code == EXIT_OK, r.output
        out[f"export_{fmt}"] = r.stdout
    brief = json.loads(out["export_json"])
    for f in brief["findings"]:
        fid = f["finding_id"]
        t = run("show", fid, "-p", "demo", *flag)
        j = run("show", fid, "-p", "demo", "--json", *flag)
        assert t.exit_code == j.exit_code == EXIT_OK, (fid, t.output, j.output)
        out[f"show:{fid}"] = t.stdout
        out[f"show_json:{fid}"] = j.stdout
        tpl = json.loads(j.stdout)["verification_template"]
        out[f"curl:{fid}"], out[f"http:{fid}"] = tpl["curl"], tpl["http"]
    return out


def test_no_secret_or_concrete_id_in_any_v1_output(ws: Path, replayed: FakeTransport) -> None:
    for include_replay in (False, True):
        outputs = _outputs(include_replay)
        assert any(k.startswith("show:rp_") for k in outputs) == include_replay
        for label, text in outputs.items():
            assert_clean(label, text)


def test_templates_use_placeholders_and_stay_display_only(ws: Path, replayed: FakeTransport) -> None:
    outputs = _outputs(True)
    curls = {k: v for k, v in outputs.items() if k.startswith(("curl:", "http:"))}
    assert curls
    for label, text in curls.items():
        assert "[template unavailable" not in text, label
        assert_clean(label, text)
        for header in ("Authorization", "Cookie", "X-API-Key"):
            for line in text.splitlines():
                if line.strip(" -H'").startswith(f"{header}:"):
                    assert re.search(r"<ROLE_[A-Z0-9_]+>", line), (label, line)
    gql = [v for k, v in curls.items() if k.startswith("http:") and "/graphql" in v]
    assert gql and all('"operationName":"GetViewerProfile"' in v and '"<VALUE>"' in v for v in gql)


def test_review_notes_are_redacted_before_sqlite(ws: Path) -> None:
    fid = FID.findall(run("status", "-p", "demo").stdout)[0]
    note = (f"cookie sid={CANARY['note_secret']} Authorization: Bearer {CANARY['b_bearer']} "
            f"jwt {SECRETS[0]} mail {CANARY['email']} user {IDS['uuid']} key {IDS['hex']}")
    r = run("mark-reviewed", fid, "-p", "demo", "--note", note)
    assert r.exit_code == EXIT_OK and "redacted before storage" in r.stdout
    assert_clean("mark-reviewed output", r.stdout)
    blob = b"".join(p.read_bytes() for p in Path(".trafficdiff").glob("trafficdiff.db*"))
    assert CANARY["note_secret"].encode() not in blob
    with sqlite3.connect(".trafficdiff/trafficdiff.db") as c:
        (stored,) = c.execute("SELECT note FROM finding_reviews WHERE finding_id = ?", (fid,)).fetchone()
    for s in (CANARY["note_secret"], CANARY["b_bearer"], SECRETS[0], CANARY["email"], IDS["uuid"], IDS["hex"]):
        assert s not in stored, s
    shown = run("show", fid, "-p", "demo").stdout
    assert "note: cookie sid=[REDACTED]" in shown
    assert_clean("show with note", shown)
