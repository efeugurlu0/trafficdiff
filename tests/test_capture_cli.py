"""v1.1 `trafficdiff capture` end to end through the CLI with a fake browser
(real guard, HAR writer, import pipeline, SQLite and cleanup; offline)."""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from capture_fakes import ORIGIN, FakeBrowser, FakeSite, Page
from typer.testing import CliRunner

from trafficdiff import cli
from trafficdiff.capture import workspace as ws_mod
from trafficdiff.cli import EXIT_ERROR, EXIT_INTERRUPTED, EXIT_OK, EXIT_USAGE, app
from trafficdiff.importer import CaptureImportError
from trafficdiff.ingest import Ingestor
from trafficdiff.storage import Repository

ROOT = Path(__file__).resolve().parent.parent
runner = CliRunner()


def site(order_id: int) -> FakeSite:
    pages = {
        "/home": Page(links=["/orders", "/account/logout"],
                      subrequests=[("GET", "https://api.target.com/v1/me", "fetch", None),
                                   ("GET", "https://cdn.example.net/app.js", "script", None)]),
        "/orders": Page(links=[f"/orders/{order_id}"],
                        subrequests=[("GET", "https://api.target.com/v1/orders", "fetch", None)]),
        f"/orders/{order_id}": Page(subrequests=[("GET", f"https://api.target.com/v1/orders/{order_id}",
                                                  "fetch", None)]),
    }
    api = {"/v1/me": {"id": order_id, "email": "alice.synthetic@example.test"},
           "/v1/orders": {"items": [order_id]}, f"/v1/orders/{order_id}": {"id": order_id, "total": 5}}
    return FakeSite(pages, api)


@pytest.fixture
def wsp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    shutil.copy(ROOT / "config.yaml", tmp_path / "config.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    monkeypatch.setattr(cli, "_capture_preflight", lambda: None)
    monkeypatch.setattr(cli, "_capture_wait", lambda: None)
    assert runner.invoke(app, ["init", "acme"]).exit_code == 0
    return tmp_path


def use_site(monkeypatch: pytest.MonkeyPatch, s: FakeSite, browsers: list | None = None) -> None:
    def factory(guard, browser, headless, nav_timeout):
        b = FakeBrowser(s, guard)
        if browsers is not None:
            browsers.append(b)
        return b
    monkeypatch.setattr(cli, "_capture_browser", factory)


def tmp_left(root: Path) -> list[str]:
    base = root / ".trafficdiff" / "tmp"
    return [p.name for p in base.rglob("*")] if base.exists() else []


def db_bytes(root: Path) -> bytes:
    return (root / ".trafficdiff" / "trafficdiff.db").read_bytes()


def cap(*args: str):
    return runner.invoke(app, ["capture", "-p", "acme", *args])


def test_role_a_discovery_imports_writes_plan_and_cleans_up(wsp, monkeypatch):
    browsers: list = []
    use_site(monkeypatch, site(111), browsers)
    r = cap("--role", "A", "--start-url", ORIGIN + "/home", "--login-url", ORIGIN + "/login")
    assert r.exit_code == EXIT_OK, r.output
    out = r.output
    assert "capture 'A' (discovery): 3 pages visited" in out
    assert "imported 6 exchanges into 'acme' as 'A'" in out
    assert "temp files: 1 deleted and temp directory removed (ordinary deletion, not a secure erase)" in out
    assert tmp_left(wsp) == []
    assert browsers[0].logins == [ORIGIN + "/login"]
    plan = json.loads((wsp / ".trafficdiff/capture/acme/A/discovery-plan.json").read_text())
    assert "/orders/{id}" in [x["route"] for x in plan["normalized_routes"]]
    assert "111" not in json.dumps(plan)
    cov = json.loads((wsp / ".trafficdiff/capture/acme/A/coverage.json").read_text())
    assert cov["import"]["state"] == "imported" and cov["temp_files"]["state"] == "deleted"
    assert (wsp / ".trafficdiff/.gitignore").read_text().strip().endswith("*")
    raw = db_bytes(wsp)
    assert b"s3cr3t-session" not in raw and b"alice.synthetic@example.test" not in raw
    assert b"pass=b" not in raw  # login traffic never recorded
    conn = sqlite3.connect(wsp / ".trafficdiff/trafficdiff.db")
    rows = conn.execute("SELECT role_label, path, source_file FROM captures ORDER BY id").fetchall()
    conn.close()
    assert {r[0] for r in rows} == {"A"}
    assert {r[2] for r in rows} == {"capture-A.har"}
    assert "/v1/orders/{id}" in {r[1] for r in rows}
    assert not any("cdn.example.net" in r[1] or "logout" in r[1] for r in rows)


def test_role_b_replays_plan_and_reports_ab_coverage(wsp, monkeypatch):
    use_site(monkeypatch, site(111))
    assert cap("--role", "A", "--start-url", ORIGIN + "/home").exit_code == EXIT_OK
    browsers: list = []
    use_site(monkeypatch, site(222), browsers)
    r = cap("--role", "B", "--plan", ".trafficdiff/capture/acme/A/discovery-plan.json", "--json")
    assert r.exit_code == EXIT_OK, r.output
    rep = json.loads(r.output)
    assert rep["mode"] == "plan_replay"
    assert rep["comparison"]["shared"] == ["/home", "/orders", "/orders/{id}"]
    assert rep["comparison"]["a_only"] == [] and rep["comparison"]["b_only"] == []
    assert not any("111" in u for u in browsers[0].gotos)
    assert browsers[0].gotos[0] == ORIGIN + "/home"  # default start = plan start route
    conn = sqlite3.connect(wsp / ".trafficdiff/trafficdiff.db")
    roles = {r[0] for r in conn.execute("SELECT DISTINCT role_label FROM captures")}
    conn.close()
    assert roles == {"A", "B"}
    assert tmp_left(wsp) == []
    # the imported pair feeds the existing analysis commands
    assert runner.invoke(app, ["diff", "-p", "acme", "--a", "A", "--b", "B"]).exit_code == EXIT_OK


def test_import_failure_still_cleans_up_and_exits_1(wsp, monkeypatch):
    use_site(monkeypatch, site(111))

    def boom(self, *a, **k):
        raise CaptureImportError("cannot read HAR")
    monkeypatch.setattr(Ingestor, "ingest_file", boom)
    r = cap("--role", "A", "--start-url", ORIGIN + "/home")
    assert r.exit_code == EXIT_ERROR
    assert "import FAILED: 0 of 0 records written. cannot read HAR" in r.output
    assert "temp files: 1 deleted" in r.output
    assert tmp_left(wsp) == []
    cov = json.loads((wsp / ".trafficdiff/capture/acme/A/coverage.json").read_text())
    assert cov["import"]["state"] == "failed"
    assert (wsp / ".trafficdiff/capture/acme/A/discovery-plan.json").exists()  # value-free plan is kept


def test_partial_import_is_reported_accurately(wsp, monkeypatch):
    use_site(monkeypatch, site(111))
    real = Repository.add_capture
    calls = {"n": 0}

    def flaky(self, *a, **k):
        calls["n"] += 1
        if calls["n"] == 3:
            raise sqlite3.OperationalError("disk I/O error")
        return real(self, *a, **k)
    monkeypatch.setattr(Repository, "add_capture", flaky)
    r = cap("--role", "A", "--start-url", ORIGIN + "/home")
    assert r.exit_code == EXIT_ERROR
    assert "import PARTIAL: 2 of 6 records written. database error (OperationalError)" in r.output
    assert tmp_left(wsp) == []


def test_browser_crash_mid_walk_cleans_up(wsp, monkeypatch):
    class Crashing(FakeBrowser):
        def goto(self, url):
            raise RuntimeError("Target closed https://app.target.com/?token=abc")
    monkeypatch.setattr(cli, "_capture_browser", lambda g, *a: Crashing(site(1), g))
    r = cap("--role", "A", "--start-url", ORIGIN + "/home")
    assert r.exit_code == EXIT_ERROR
    assert "capture failed (RuntimeError)" in r.output and "token=abc" not in r.output
    assert "temp files: 1 deleted" in r.output
    assert tmp_left(wsp) == []


def test_ctrl_c_during_login_cleans_up_and_exits_130(wsp, monkeypatch):
    use_site(monkeypatch, site(1))

    def interrupt():
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "_capture_wait", interrupt)
    r = cap("--role", "A", "--start-url", ORIGIN + "/home")
    assert r.exit_code == EXIT_INTERRUPTED
    assert "interrupted: nothing imported" in r.output
    assert tmp_left(wsp) == []
    assert not (wsp / ".trafficdiff/trafficdiff.db").exists() or b"/v1/me" not in db_bytes(wsp)


def test_cleanup_failure_is_reported(wsp, monkeypatch):
    use_site(monkeypatch, site(1))
    real = ws_mod._remove
    monkeypatch.setattr(ws_mod, "_remove", lambda p: None if p.suffix == ".har" else real(p))
    monkeypatch.setattr(ws_mod, "_RETRY_DELAY", 0)
    r = cap("--role", "A", "--start-url", ORIGIN + "/home")
    assert r.exit_code == EXIT_ERROR
    assert "temp files: CLEANUP FAILED, still present: capture-A.har" in r.output


def test_no_login_skips_pause(wsp, monkeypatch):
    browsers: list = []
    use_site(monkeypatch, site(1), browsers)
    monkeypatch.setattr(cli, "_capture_wait", lambda: pytest.fail("login pause with --no-login"))
    r = cap("--role", "anon", "--start-url", ORIGIN + "/home", "--no-login", "--headless")
    assert r.exit_code == EXIT_OK, r.output
    assert browsers[0].logins == []


def test_empty_capture_imports_nothing(wsp, monkeypatch):
    use_site(monkeypatch, FakeSite({}))
    r = cap("--role", "A", "--start-url", ORIGIN + "/home")
    assert r.exit_code == EXIT_OK
    assert "HAR: 1 entries recorded" in r.output  # the 404 document itself
    use_site(monkeypatch, FakeSite({"/home": Page(redirect="https://evil.example/")}))
    r = cap("--role", "A2", "--start-url", ORIGIN + "/home")
    assert r.exit_code == EXIT_OK


@pytest.mark.parametrize("args,msg", [
    (["--role", "A", "--start-url", "https://evil.example/"], "scope.allowed_hosts"),
    (["--role", "A", "--start-url", ORIGIN + "/home", "--headless"], "--headless needs --no-login"),
    (["--role", "A/../x", "--start-url", ORIGIN + "/home"], "--role must be"),
    (["--role", "A", "--start-url", ORIGIN + "/home", "--max-pages", "0"], "--max-pages must be between"),
    (["--role", "A", "--start-url", ORIGIN + "/home", "--max-depth", "11"], "--max-depth must be between"),
    (["--role", "A", "--start-url", ORIGIN + "/home", "--allow-path", "app"], "invalid capture option"),
    (["--role", "A", "--start-url", ORIGIN + "/home", "--allow-path", "/app"], "outside --allow-path"),
    (["--role", "A", "--start-url", ORIGIN + "/home", "--login-url", "https://idp.example/"], "--login-url"),
    (["--role", "A", "--start-url", ORIGIN + "/home", "--browser", "edge"], "--browser"),
    (["--role", "A"], "--start-url is required"),
    (["--role", "B", "--plan", "nope.json"], "cannot read plan"),
])
def test_usage_errors(wsp, monkeypatch, args, msg):
    monkeypatch.setattr(cli, "_capture_browser", lambda *a: pytest.fail("browser started"))
    r = cap(*args)
    assert r.exit_code == EXIT_USAGE, r.output
    assert msg in r.output
    assert tmp_left(wsp) == []


def test_login_host_allows_sso_login_url(wsp, monkeypatch):
    use_site(monkeypatch, site(1))
    r = cap("--role", "A", "--start-url", ORIGIN + "/home", "--login-url", "https://login.idp-example.com/x",
            "--login-host", "login.idp-example.com")
    assert r.exit_code == EXIT_OK, r.output


def test_plan_for_other_project_rejected(wsp, monkeypatch):
    use_site(monkeypatch, site(1))
    assert cap("--role", "A", "--start-url", ORIGIN + "/home").exit_code == EXIT_OK
    assert runner.invoke(app, ["init", "other"]).exit_code == 0
    r = runner.invoke(app, ["capture", "-p", "other", "--role", "B",
                            "--plan", ".trafficdiff/capture/acme/A/discovery-plan.json"])
    assert r.exit_code == EXIT_USAGE and "made for project 'acme'" in r.output


def test_unknown_project_fails_before_browser(wsp, monkeypatch):
    monkeypatch.setattr(cli, "_capture_browser", lambda *a: pytest.fail("browser started"))
    r = runner.invoke(app, ["capture", "-p", "nope", "--role", "A", "--start-url", ORIGIN + "/home"])
    assert r.exit_code == EXIT_ERROR and "unknown project" in r.output


def test_missing_browser_extra_gives_install_hint(tmp_path, monkeypatch):
    shutil.copy(ROOT / "config.yaml", tmp_path / "config.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    assert runner.invoke(app, ["init", "acme"]).exit_code == 0
    monkeypatch.setitem(sys.modules, "playwright", None)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)
    monkeypatch.setattr(cli, "_capture_browser", lambda *a: pytest.fail("browser started"))
    r = runner.invoke(app, ["capture", "-p", "acme", "--role", "A", "--start-url", ORIGIN + "/home"])
    assert r.exit_code == EXIT_USAGE
    assert 'pip install "trafficdiff[browser]"' in r.output and "playwright install chromium" in r.output
    assert "Traceback" not in r.output
    assert not (tmp_path / ".trafficdiff" / "tmp").exists()


def test_driver_reports_missing_extra_directly(monkeypatch):
    from trafficdiff.capture.pw_driver import BrowserExtraMissing, PlaywrightBrowser
    from trafficdiff.capture.guard import NetworkGuard
    from capture_fakes import rules

    monkeypatch.setitem(sys.modules, "playwright", None)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)
    with pytest.raises(BrowserExtraMissing):
        with PlaywrightBrowser(NetworkGuard(rules())):
            pass


def test_core_never_imports_playwright():
    code = ("import sys; import trafficdiff.cli, trafficdiff.capture.session, trafficdiff.capture.guard; "
            "print('playwright' in sys.modules)")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         env={"PYTHONPATH": str(ROOT / "src"), "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", "")},
                         check=True)
    assert out.stdout.strip() == "False"


def test_pyproject_declares_optional_browser_extra():
    import tomllib

    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert [d for d in data["project"]["optional-dependencies"]["browser"] if d.startswith("playwright>=")]
    assert not any("playwright" in d for d in data["project"]["dependencies"])


JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJjYXB0dXJlLWNhbmFyeSJ9.Y2FwdHVyZS1jYW5hcnktc2ln"
CANARIES = ("capture-canary-pw", "canary.person@example.test", JWT, "s3cr3t-session", "q-token-canary",
            "Jane Canary-Doe", "987654321")


def test_capture_canaries_never_reach_db_plan_report_or_output(wsp, monkeypatch):
    from capture_fakes import Link

    pages = {
        "/home": Page(links=[Link("/people/987654321?token=q-token-canary", text="Jane Canary-Doe"),
                             Link("/settings", text="Settings for canary.person@example.test")],
                      subrequests=[("GET", "https://api.target.com/v1/me?access_token=q-token-canary", "fetch", None)]),
        "/people/987654321": Page(),
        "/settings": Page(),
    }
    api = {"/v1/me?access_token=q-token-canary": {"email": "canary.person@example.test", "token": JWT,
                                                  "password": "capture-canary-pw"}}
    use_site(monkeypatch, FakeSite(pages, api))
    r = cap("--role", "A", "--start-url", ORIGIN + "/home")
    assert r.exit_code == EXIT_OK, r.output
    r2 = cap("--role", "A2", "--start-url", ORIGIN + "/home", "--json")
    assert r2.exit_code == EXIT_OK
    blobs = {"output": (r.output + r2.output).encode(), "db": db_bytes(wsp)}
    for f in (wsp / ".trafficdiff" / "capture").rglob("*"):
        if f.is_file():
            blobs[str(f)] = f.read_bytes()
    for name, blob in blobs.items():
        for c in CANARIES:
            assert c.encode() not in blob, (name, c)
    assert tmp_left(wsp) == []
