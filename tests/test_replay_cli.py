"""v0.4 `trafficdiff replay` end to end with an in-memory transport and resolver.

Covers dry-run purity (no DNS, no socket, no DB write, no env secret read), auth-swap
isolation, canary absence across SQLite (+ WAL/SHM), exports, stdout/stderr, logs and
temp files, `--include-replay` opt-in, and byte-identical v0.3.1 outputs without it.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from trafficdiff import cli
from trafficdiff.cli import EXIT_OK, EXIT_USAGE, app
from trafficdiff.replay.scrub import OutboundRequest
from trafficdiff.replay.transport import Limits, TransportResponse

ROOT = Path(__file__).resolve().parent.parent
runner = CliRunner()

A = {k: f"Zq{k.upper()}ACanary9{i}" for i, k in enumerate(("bearer", "cookie", "apikey", "qtoken", "pw", "csrf"))}
B = {k: f"Zq{k.upper()}BCanary9{i}" for i, k in enumerate(("bearer", "qtoken"))}
ECHO = "ZqSERVERECHOCanary77"
ALL_CANARIES = (*A.values(), *B.values(), ECHO)
PUBLIC = "93.184.216.34"


def _hdr(pairs: list[tuple[str, str]]) -> list[dict[str, str]]:
    return [{"name": n, "value": v} for n, v in pairs]


def _entry(method: str, url: str, body: Any, status: int = 200, post: tuple[str, str] | None = None) -> dict[str, Any]:
    auth = [("Authorization", f"Bearer {A['bearer']}"), ("Cookie", f"sid={A['cookie']}; theme=dark"),
            ("X-API-Key", A["apikey"]), ("X-CSRF-Token", A["csrf"]), ("Accept", "application/json")]
    req: dict[str, Any] = {"method": method, "url": url, "headers": _hdr(auth)}
    if post:
        req["postData"] = {"mimeType": post[0], "text": post[1]}
    return {"request": req, "response": {"status": status, "headers": _hdr([("Content-Type", "application/json")]),
                                         "content": {"mimeType": "application/json", "text": json.dumps(body)}}}


def _scan(label: str, data: bytes | str) -> None:
    blob = data if isinstance(data, bytes) else data.encode("utf-8", "surrogateescape")
    leaked = [c for c in ALL_CANARIES if c.encode() in blob]
    assert not leaked, f"canaries leaked into {label}: {leaked}"


class FakeTransport:
    """Echoes credentials back like a careless server would (tests storage-side scrubbing)."""

    def __init__(self) -> None:
        self.sent: list[tuple[OutboundRequest, str]] = []
        self.lock = threading.Lock()

    def send(self, req: OutboundRequest, pinned_ip: str, limits: Limits) -> TransportResponse:
        with self.lock:
            self.sent.append((req, pinned_ip))
        auth = dict(req.headers).get("Authorization", "")
        if req.target.path.startswith("/api/big"):
            return TransportResponse(200, (("Content-Type", "application/json"),), None, limits.max_response_bytes + 1,
                                     True)
        if req.target.path.startswith("/api/admin"):
            return TransportResponse(403, (("Content-Type", "application/json"),), b'{"error":"denied"}', 18, False)
        body = json.dumps({"id": 1, "name": "n", "echo": auth, "bare": auth.split()[-1] if auth else "", "session_token": ECHO, "you": req.query}).encode()
        return TransportResponse(200, (("Content-Type", "application/json"),
                                       ("Set-Cookie", f"sid={ECHO}; HttpOnly"), ("X-Echo", auth)),
                                 body, len(body), False)


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    work = tmp_path / "ws"
    work.mkdir()
    cfg = yaml.safe_load((ROOT / "config.yaml").read_text())
    cfg["replay"] = {
        "allowed_hosts": ["api.target.com"],
        "credentials": {"B": {"headers": {"Authorization": "env:TD_TEST_B_AUTH"},
                              "query": {"access_token": "env:TD_TEST_B_QTOKEN"}}},
    }
    (work / "config.yaml").write_text(yaml.safe_dump(cfg))
    monkeypatch.chdir(work)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    tmp = tmp_path / "tmpdir"
    tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp))
    for var in ("TMPDIR", "TEMP", "TMP"):
        monkeypatch.setenv(var, str(tmp))
    monkeypatch.setenv("TD_TEST_B_AUTH", f"Bearer {B['bearer']}")
    monkeypatch.setenv("TD_TEST_B_QTOKEN", B["qtoken"])
    har = {"log": {"entries": [
        _entry("GET", "https://api.target.com/api/users/1", {"id": 1, "name": "a", "email": "a@x.test"}),
        _entry("GET", f"https://api.target.com/api/feed?access_token={A['qtoken']}&page=1", {"items": [1]}),
        _entry("GET", "https://api.target.com/api/admin/stats", {"users": 3}),
        _entry("GET", "https://api.target.com/api/big", {"x": 1}),
        _entry("PATCH", "https://api.target.com/api/users/1", {"id": 1},
               post=("application/json", json.dumps({"password": A["pw"], "name": "x"}))),
        _entry("POST", "https://api.target.com/api/upload", {"ok": 1},
               post=("multipart/form-data; boundary=zz", "--zz\r\nContent-Disposition: form-data; name=f\r\n\r\nx\r\n--zz--")),
        _entry("GET", "https://evil.com/api/users/1", {"x": 1}),
        _entry("GET", "https://api.target.com/api/users/1", {"id": 1, "name": "a", "email": "a@x.test"}),  # duplicate
    ]}}
    (work / "a.har").write_text(json.dumps(har))
    (work / "b.har").write_text(json.dumps({"log": {"entries": [
        _entry("GET", "https://api.target.com/api/users/1", {"id": 1, "name": "b"}, status=200)]}}))
    yield work


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeTransport:
    t = FakeTransport()
    resolved: list[str] = []
    monkeypatch.setattr(cli, "_replay_transport", lambda ca: t)
    monkeypatch.setattr(cli, "_replay_resolver", lambda host, port: resolved.append(host) or [PUBLIC])
    monkeypatch.setattr(cli, "_replay_sleep", lambda s: None)
    t.resolved = resolved  # type: ignore[attr-defined]
    return t


def _run(*args: str) -> Any:
    r = runner.invoke(app, ["--verbose", *args])
    _scan(f"output of {args[:2]}", r.output)
    return r


def _import_baseline() -> None:
    assert _run("init", "p").exit_code == EXIT_OK
    assert _run("import", "a.har", "-p", "p", "-l", "A").exit_code == EXIT_OK
    assert _run("import", "b.har", "-p", "p", "-l", "B").exit_code == EXIT_OK


def test_dry_run_is_default_and_touches_nothing(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _import_baseline()
    monkeypatch.setattr(cli, "_replay_transport", lambda ca: pytest.fail("transport created in dry-run"))
    monkeypatch.setattr(cli, "_replay_resolver", lambda h, p: pytest.fail("DNS lookup in dry-run"))
    db = ws / ".trafficdiff" / "trafficdiff.db"
    before = db.read_bytes()
    r = _run("replay", "a.har", "-p", "p", "--source-role", "A", "--as-role", "B")
    assert r.exit_code == EXIT_OK, r.output
    assert db.read_bytes() == before                               # nothing written
    assert "nothing sent" in r.output and "not vulnerability verdicts" in r.output
    assert "[env:" not in r.output                                 # placeholders never printed as values
    lines = [ln for ln in r.output.splitlines() if ln.startswith("#")]
    assert len(lines) == 6                                         # 7 in scope, 1 duplicate
    assert "eligible  GET    api.target.com/api/users/{id}" in lines[0]
    assert "(method_requires_allow_mutations)" in r.output
    assert "credentials=access_token,authorization" in lines[1]


def test_dry_run_never_reads_credential_env(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TD_TEST_B_AUTH")
    _import_baseline()
    r = _run("replay", "a.har", "-p", "p", "--source-role", "A", "--as-role", "B", "--json")
    assert r.exit_code == EXIT_OK, r.output
    data = json.loads(r.output.split("\nReplay observations")[0])
    assert data["mode"] == "dry-run" and {x["decision"] for x in data["requests"]} == {"eligible", "refused"}


def test_active_requires_allowed_hosts_and_env(ws: Path, fake: FakeTransport, monkeypatch: pytest.MonkeyPatch) -> None:
    _import_baseline()
    monkeypatch.delenv("TD_TEST_B_AUTH")
    r = _run("replay", "a.har", "-p", "p", "--source-role", "A", "--as-role", "B", "--allow-active")
    assert r.exit_code == EXIT_USAGE and "TD_TEST_B_AUTH" in r.output and fake.sent == []
    cfg = yaml.safe_load((ws / "config.yaml").read_text())
    cfg["replay"]["allowed_hosts"] = []
    (ws / "config.yaml").write_text(yaml.safe_dump(cfg))
    r = _run("replay", "a.har", "-p", "p", "--source-role", "A", "--as-role", "unauth", "--allow-active")
    assert r.exit_code == EXIT_USAGE and "allowed_hosts is empty" in r.output


def test_usage_errors(ws: Path, fake: FakeTransport) -> None:
    _import_baseline()
    base = ("replay", "a.har", "-p", "p", "--source-role", "A")
    assert _run(*base, "--as-role", "B", "--allow-active", "--dry-run").exit_code == EXIT_USAGE
    assert _run(*base, "--as-role", "member").exit_code == EXIT_USAGE          # no credentials configured
    assert _run(*base, "--as-role", "B", "--rate", "0").exit_code == EXIT_USAGE
    assert _run(*base, "--as-role", "B", "--concurrency", "9").exit_code == EXIT_USAGE
    assert _run(*base, "--as-role", "B", "--timeout", "0").exit_code == EXIT_USAGE
    assert _run(*base, "--as-role", "B", "--max-requests", "0").exit_code == EXIT_USAGE
    cfg = yaml.safe_load(Path("config.yaml").read_text())
    cfg["replay"]["credentials"]["unauth"] = {"headers": {"Authorization": "env:X"}}
    Path("config.yaml").write_text(yaml.safe_dump(cfg))
    r = _run(*base, "--as-role", "unauth")
    assert r.exit_code == EXIT_USAGE and "unauthenticated" in r.output
    assert fake.sent == []


def test_active_run_full_canary_scan(ws: Path, fake: FakeTransport, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    _import_baseline()
    db = ws / ".trafficdiff" / "trafficdiff.db"
    holder = sqlite3.connect(db)
    assert holder.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
    holder.execute("SELECT count(*) FROM sqlite_master").fetchone()
    try:
        r = _run("replay", "a.har", "-p", "p", "--source-role", "A", "--as-role", "B", "--allow-active",
                 "--allow-mutations", "--max-response-bytes", "4096")
        assert r.exit_code == EXIT_OK, r.output
        # auth isolation on the wire: only B credentials, never A's
        assert len(fake.sent) == 4 and {ip for _, ip in fake.sent} == {PUBLIC}  # PATCH refused: no B password
        for req, _ in fake.sent:
            wire = json.dumps([req.request_target, req.headers, (req.body or b"").decode()])
            assert not [c for c in A.values() if c in wire], wire
            assert dict(req.headers)["Authorization"] == f"Bearer {B['bearer']}"
            assert (B["qtoken"] in req.query) == (req.target.path == "/api/feed")
        for args in (
            ("replay-results", "-p", "p"),
            ("replay-results", "-p", "p", "-f", "json"),
            ("matrix", "-p", "p", "--include-replay", "-f", "json", "-o", "m.json"),
            ("export", "-p", "p", "--include-replay", "-f", "md", "-o", "r.md"),
            ("export", "-p", "p", "-f", "json", "-o", "r.json"),
        ):
            assert _run(*args).exit_code == EXIT_OK, args
        wal, shm = Path(f"{db}-wal"), Path(f"{db}-shm")
        assert wal.exists() and wal.stat().st_size > 0
        _scan("sqlite -wal", wal.read_bytes())
        _scan("sqlite -shm", shm.read_bytes())
        _scan("sqlite db", db.read_bytes())
        _scan("all rows", json.dumps([list(r) for t in ("captures", "replay_runs", "replay_results")
                                      for r in holder.execute(f"SELECT * FROM {t}")], default=str))
    finally:
        holder.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        holder.close()
    _scan("db after checkpoint", db.read_bytes())
    for f in ("m.json", "r.md", "r.json"):
        _scan(f, (ws / f).read_bytes())
    _scan("logs", caplog.text + "\n".join(r.getMessage() for r in caplog.records))
    for p in (ws.parent / "tmpdir").rglob("*"):
        if p.is_file():
            _scan(f"temp file {p.name}", p.read_bytes())


def test_payload_handling_and_outcomes_recorded(ws: Path, fake: FakeTransport) -> None:
    _import_baseline()
    r = _run("replay", "a.har", "-p", "p", "--source-role", "A", "--as-role", "B", "--allow-active",
             "--max-response-bytes", "4096")
    assert r.exit_code == EXIT_OK, r.output
    assert [req.method for req, _ in fake.sent] == ["GET"] * 4  # GET-only default
    conn = sqlite3.connect(ws / ".trafficdiff" / "trafficdiff.db")
    conn.row_factory = sqlite3.Row
    rows = {r["seq"]: dict(r) for r in conn.execute("SELECT * FROM replay_results")}
    assert rows[1]["outcome"] == "sent" and rows[1]["response_observation"] == "json_resource_response"
    assert rows[1]["baseline_capture_id"] is not None and rows[1]["concrete_resource_hash"]
    base = conn.execute("SELECT concrete_resource_hash FROM captures WHERE id = ?",
                        (rows[1]["baseline_capture_id"],)).fetchone()[0]
    assert base == rows[1]["concrete_resource_hash"]  # deterministic linkage to the imported capture
    assert rows[3]["baseline_comparison"] == "access_diverged" and rows[3]["status_code"] == 403
    assert rows[4]["truncated"] == 1 and rows[4]["response_bytes"] > 4096
    big = conn.execute("SELECT response_body FROM captures WHERE id = ?", (rows[4]["capture_id"],)).fetchone()
    assert big[0] is None
    assert rows[5]["reason"] == "method_requires_allow_mutations"
    assert rows[6]["reason"] == "method_requires_allow_mutations"
    run = conn.execute("SELECT * FROM replay_runs").fetchone()
    assert run["mode"] == "active" and run["sent"] == 4 and "TD_TEST" not in run["settings"]
    assert all(r["origin"] == "replay" for r in conn.execute("SELECT origin FROM captures WHERE replay_run_id IS NOT NULL"))
    text = r.output.lower()
    assert "vulnerab" not in text.replace("not vulnerability verdicts", "") and "confirmed" not in text


def test_multipart_refused_even_with_mutations(ws: Path, fake: FakeTransport) -> None:
    _import_baseline()
    r = _run("replay", "a.har", "-p", "p", "--source-role", "A", "--as-role", "B", "--allow-mutations")
    assert "(multipart_not_supported)" in r.output
    assert "(unresolved_secret_body_key)" in r.output  # PATCH with a password and no B body credential


def test_v031_outputs_unchanged_without_include_replay(ws: Path, fake: FakeTransport) -> None:
    _import_baseline()
    before = {}
    for name, args in (("matrix", ("matrix", "-p", "p", "-f", "json")), ("inventory", ("inventory", "-p", "p")),
                       ("list", ("list", "-p", "p"))):
        before[name] = _run(*args).output
    assert _run("export", "-p", "p", "-o", "before.md").exit_code == EXIT_OK
    assert _run("replay", "a.har", "-p", "p", "--source-role", "A", "--as-role", "unauth",
                "--allow-active").exit_code == EXIT_OK
    for name, args in (("matrix", ("matrix", "-p", "p", "-f", "json")), ("inventory", ("inventory", "-p", "p")),
                       ("list", ("list", "-p", "p"))):
        assert _run(*args).output == before[name], name
    assert _run("export", "-p", "p", "-o", "after.md").exit_code == EXIT_OK
    assert (ws / "before.md").read_bytes() == (ws / "after.md").read_bytes()
    with_replay = json.loads(_run("matrix", "-p", "p", "-f", "json", "--include-replay").output)
    assert "unauth" in with_replay["roles"] and "unauth" not in json.loads(before["matrix"])["roles"]


def test_include_replay_prefers_replayed_response(ws: Path, fake: FakeTransport) -> None:
    _import_baseline()
    assert _run("replay", "a.har", "-p", "p", "--source-role", "A", "--as-role", "B",
                "--allow-active").exit_code == EXIT_OK
    m = json.loads(_run("matrix", "-p", "p", "-f", "json", "--include-replay", "--roles", "A,B").output)
    admin = next(r for r in m["rows"] if r["endpoint"].endswith("/api/admin/stats"))
    assert admin["statuses"]["B"] == 403  # replayed 403 (B had no capture of this endpoint)
