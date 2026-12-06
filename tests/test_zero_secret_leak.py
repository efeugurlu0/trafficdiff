"""Zero-secret leak verification: synthetic canaries in every secret position, then every
artifact TrafficDiff writes or prints is scanned for them.

Scanned: the SQLite file plus its -wal and -shm files (WAL journal mode), exported
Markdown/JSON reports, matrix/signals files, CLI stdout/stderr, captured log output
at DEBUG, exception messages and tracebacks of the fail-closed and crash paths, and
any temporary file created during import/export.
"""

import base64
import json
import re
import logging
import shutil
import sqlite3
import tempfile
import traceback
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from trafficdiff import cli
from trafficdiff.cli import EXIT_ERROR, EXIT_OK, app
from trafficdiff.redactor import REDACTION_FAILED, RedactionError, Redactor
from trafficdiff.storage import Repository

ROOT = Path(__file__).resolve().parent.parent
runner = CliRunner()


def _b64url(obj: Any) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


# Canaries: unique, letters/digits only (valid in headers, URLs, base64url and JSON).
C = {name: f"Zq{name.upper()}Canary7x{i:02d}" for i, name in enumerate((
    "bearer", "apikey", "xauth", "basicpass", "cookie", "setcookie", "urltoken", "urlapikey",
    "password", "refresh", "strjson", "multipart", "b64json", "b64pair", "jwtclaim", "jwtsig",
    "gqlpw", "reqpw", "burpbearer", "burpcookie", "burppw", "csrf", "clientsecret",
))}
EMAIL = "canary.person.7x@example.test"
JWT = f"{_b64url({'alg': 'HS256', 'typ': 'JWT'})}.{_b64url({'sub': C['jwtclaim'], 'role': 'admin'})}.{C['jwtsig']}"
BASIC = _b64(f"admin:{C['basicpass']}")
B64_JSON = _b64(json.dumps({"secret": C["b64json"]}))
B64_PAIR = _b64(f"svc:{C['b64pair']}")
# Derived forms that must not appear either
DERIVED = (JWT, BASIC, B64_JSON, B64_PAIR, EMAIL, _b64url({"sub": C["jwtclaim"], "role": "admin"}))
CANARIES = (*C.values(), *DERIVED)
BOUNDARY = "----canaryBoundary"


def _hdr(pairs: list[tuple[str, str]]) -> list[dict[str, str]]:
    return [{"name": n, "value": v} for n, v in pairs]


def _entry(method: str, url: str, req_headers: list[tuple[str, str]], resp_body: Any, status: int = 200,
           resp_headers: list[tuple[str, str]] | None = None, post: tuple[str, str] | None = None) -> dict[str, Any]:
    req: dict[str, Any] = {"method": method, "url": url, "headers": _hdr(req_headers)}
    if post:
        req["postData"] = {"mimeType": post[0], "text": post[1]}
    text = resp_body if isinstance(resp_body, str) else json.dumps(resp_body)
    return {"request": req, "response": {
        "status": status, "headers": _hdr([("Content-Type", "application/json"), *(resp_headers or [])]),
        "content": {"mimeType": "application/json", "text": text}}}


def _har_a() -> dict[str, Any]:
    auth = [
        ("Authorization", f"Bearer {C['bearer']}"), ("X-API-Key", C["apikey"]), ("X-Auth-Token", C["xauth"]),
        ("Proxy-Authorization", f"Basic {BASIC}"), ("Cookie", f"session={C['cookie']}; theme=dark"),
        ("X-CSRF-Token", C["csrf"]), ("Origin", "https://evil.example"),
    ]
    multipart = (f"--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{C['multipart']}\r\n"
                 f"--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n--{BOUNDARY}--\r\n")
    batch = [{"operationName": "Login", "query": "mutation Login { login }", "variables": {"password": C["gqlpw"]}},
             {"operationName": "Me", "query": "query Me { me { id } }"}]
    return {"log": {"entries": [
        _entry("GET", f"https://api.target.com/api/users/1?access_token={C['urltoken']}&api_key={C['urlapikey']}&page=1",
               auth, {
                   "id": 1, "email": EMAIL, "password": C["password"],
                   "nested": {"refresh_token": C["refresh"], "deep": [{"client_secret": C["clientsecret"]}]},
                   "config": json.dumps({"client_secret": C["strjson"]}),
                   "blob": B64_JSON, "svc": B64_PAIR, "id_token": JWT, "role": "admin",
               }, resp_headers=[("Set-Cookie", f"token={C['setcookie']}; HttpOnly"),
                                ("Access-Control-Allow-Origin", "https://evil.example"),
                                ("Access-Control-Allow-Credentials", "true"), ("Cache-Control", "public")]),
        _entry("GET", f"https://api.target.com/api/session/{JWT}", [("Authorization", f"Bearer {JWT}")], {"ok": True}),
        _entry("POST", "https://api.target.com/api/upload", auth, {"uploaded": True},
               post=(f"multipart/form-data; boundary={BOUNDARY}", multipart)),
        _entry("PATCH", "https://api.target.com/api/users/1", auth, {"id": 1, "role": "admin"},
               post=("application/json", json.dumps({"password": C["reqpw"], "role": "admin"}))),
        _entry("POST", "https://api.target.com/graphql", auth,
               [{"data": {"login": {"accessToken": C["password"]}}}, {"data": {"me": {"id": 1}}}],
               post=("application/json", json.dumps(batch))),
    ]}}


def _burp_b(path: Path) -> None:
    req = (f"GET /api/users/2 HTTP/1.1\r\nHost: api.target.com\r\nAuthorization: Bearer {C['burpbearer']}\r\n"
           f"Cookie: JSESSIONID={C['burpcookie']}\r\n\r\n").encode()
    body = json.dumps({"id": 2, "email": EMAIL, "password": C["burppw"], "id_token": JWT})
    resp = f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{body}".encode()
    item = (f"<item><url><![CDATA[https://api.target.com/api/users/2]]></url><method>GET</method>"
            f'<request base64="true"><![CDATA[{base64.b64encode(req).decode()}]]></request><status>200</status>'
            f'<response base64="true"><![CDATA[{base64.b64encode(resp).decode()}]]></response></item>')
    path.write_bytes(f'<?xml version="1.0"?>\n<items burpVersion="t">{item}</items>\n'.encode())


def _scan(label: str, data: bytes | str) -> None:
    blob = data if isinstance(data, bytes) else data.encode("utf-8", "surrogateescape")
    leaked = [c for c in CANARIES if c.encode() in blob]
    assert not leaked, f"canaries leaked into {label}: {leaked}"


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    work = tmp_path / "ws"
    work.mkdir()
    shutil.copy(ROOT / "config.yaml", work / "config.yaml")
    monkeypatch.chdir(work)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    tmp = tmp_path / "tmpdir"
    tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp))
    for var in ("TMPDIR", "TEMP", "TMP"):
        monkeypatch.setenv(var, str(tmp))
    (work / "a.har").write_text(json.dumps(_har_a()))
    _burp_b(work / "b.xml")
    yield work


def _run(*args: str) -> Any:
    r = runner.invoke(app, ["--verbose", *args])
    _scan(f"output of {args[:1]}", r.output)
    if r.exc_info and r.exc_info[1] is not None and not isinstance(r.exc_info[1], SystemExit):
        _scan("traceback", "".join(traceback.format_exception(*r.exc_info)))
    return r


def test_inputs_really_contain_the_canaries(ws: Path) -> None:
    har = (ws / "a.har").read_text()
    payloads = [base64.b64decode(chunk.split("]]")[0]).decode()
                for chunk in (ws / "b.xml").read_text().split("CDATA[")[2:]]
    encoded_only = {"basicpass", "b64json", "b64pair", "jwtclaim"}  # present only inside base64 forms
    for name, value in C.items():
        if name.startswith("burp"):
            assert any(value in p for p in payloads), name
        elif name not in encoded_only:
            assert value in har, name
    for value in DERIVED:
        assert value in har or any(value in p for p in payloads)


def test_no_canary_anywhere_after_full_workflow_in_wal_mode(ws: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    assert _run("init", "leak").exit_code == EXIT_OK
    db = ws / ".trafficdiff" / "trafficdiff.db"
    holder = sqlite3.connect(db)  # held open so -wal / -shm survive every CLI connection close
    assert holder.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
    holder.execute("SELECT count(*) FROM sqlite_master").fetchone()  # maps the WAL index: not the last connection
    try:
        assert _run("import", "a.har", "-p", "leak", "-l", "admin").exit_code == EXIT_OK
        assert _run("import", "b.xml", "-p", "leak", "-l", "member").exit_code == EXIT_OK
        for args in (
            ("inventory", "-p", "leak"),
            ("diff", "-p", "leak", "--a", "admin", "--b", "member"),
            ("list", "-p", "leak"),
            ("matrix", "-p", "leak", "-f", "json", "-o", "m.json"),
            ("matrix", "-p", "leak", "--a", "admin", "--b", "member", "-o", "m2.md"),
            ("signals", "-p", "leak", "--a", "admin", "--b", "member", "-o", "s.md"),
            ("export", "-p", "leak", "-f", "md", "-o", "r.md", "--roles", "all"),
            ("export", "-p", "leak", "-f", "json", "-o", "r.json", "--a", "admin", "--b", "member"),
        ):
            assert _run(*args).exit_code == EXIT_OK, args
        wal, shm = Path(f"{db}-wal"), Path(f"{db}-shm")
        assert wal.exists() and wal.stat().st_size > 0 and shm.exists()
        _scan("sqlite -wal", wal.read_bytes())
        _scan("sqlite -shm", shm.read_bytes())
        _scan("sqlite db", db.read_bytes())
        # identifier hashes / identity columns hold no raw identifiers
        rows = holder.execute("SELECT * FROM identifier_sightings").fetchall()
        rows += holder.execute("SELECT concrete_resource_hash, jwt_metadata FROM captures").fetchall()
        assert rows
        _scan("identity rows", json.dumps(rows, default=str))
    finally:
        holder.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        holder.close()
    _scan("sqlite db after checkpoint", db.read_bytes())
    for f in ("m.json", "m2.md", "s.md", "r.md", "r.json"):
        _scan(f, (ws / f).read_bytes())
    signals_md = (ws / "s.md").read_text()  # the analyzers really ran on this data
    assert "cors_reflected_origin_with_credentials" in signals_md and "cache_public_on_authenticated" in signals_md
    _scan("log records", "\n".join(r.getMessage() for r in caplog.records))
    _scan("captured log text", caplog.text)
    # every file TrafficDiff created (reports, db, anything else) and the temp dir
    inputs = {ws / "a.har", ws / "b.xml", ws / "config.yaml"}
    created = [p for p in ws.rglob("*") if p.is_file() and p not in inputs]
    assert db in created
    for p in created:
        _scan(str(p.relative_to(ws)), p.read_bytes())
    assert list(Path(tempfile.gettempdir()).iterdir()) == []


@pytest.mark.parametrize("where", ["redactor", "identifiers", "jwt", "batch", "passive_facts"])
def test_fail_closed_on_any_phase_a_error(ws: Path, monkeypatch: pytest.MonkeyPatch,
                                          caplog: pytest.LogCaptureFixture, where: str) -> None:
    caplog.set_level(logging.DEBUG)

    def boom(*_a: Any, **_k: Any) -> Any:
        raise ValueError(f"unexpected {C['bearer']} {JWT} {EMAIL}")  # a hostile message full of raw data

    if where == "redactor":
        monkeypatch.setattr(Redactor, "_step_jwt", boom)
    elif where == "identifiers":
        monkeypatch.setattr(cli, "extract_identifiers", boom)
    elif where == "jwt":
        monkeypatch.setattr(cli, "extract_jwt_metadata", boom)
    elif where == "passive_facts":
        monkeypatch.setattr(cli, "extract_facts", boom)
    else:
        monkeypatch.setattr(cli, "decompose_all", boom)
    assert _run("init", "leak").exit_code == EXIT_OK
    r = _run("import", "a.har", "-p", "leak", "-l", "admin")
    assert r.exit_code == EXIT_ERROR and REDACTION_FAILED in r.output
    _scan("log", caplog.text)
    conn = sqlite3.connect(ws / ".trafficdiff" / "trafficdiff.db")
    assert conn.execute("SELECT count(*) FROM captures").fetchone()[0] == 0  # nothing from the file stored
    assert conn.execute("SELECT count(*) FROM endpoints").fetchone()[0] == 0
    conn.close()
    _scan("db", (ws / ".trafficdiff" / "trafficdiff.db").read_bytes())


def test_redaction_error_has_no_chained_context(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from trafficdiff.config import load_config
    from trafficdiff.importer import CapturedExchange

    def boom(*_a: Any) -> Any:
        raise KeyError(C["password"])

    monkeypatch.setattr(Redactor, "_step_set_cookie", boom)
    r = Redactor(load_config(ws / "config.yaml").redaction)
    ex = CapturedExchange(method="GET", url="https://api.target.com/", host="api.target.com", path="/",
                          query_keys=(), status_code=200, request_headers=(), response_headers=(),
                          response_mime="", response_body=None)
    with pytest.raises(RedactionError) as info:
        r.redact_exchange(ex)
    assert info.value.__context__ is None and info.value.__cause__ is None
    _scan("exception", "".join(traceback.format_exception(info.value)))


def test_post_check_rejects_unredacted_output(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from trafficdiff.config import load_config
    from trafficdiff.importer import CapturedExchange

    r = Redactor(load_config(ws / "config.yaml").redaction)
    leaky = CapturedExchange(method="GET", url="https://api.target.com/", host="api.target.com", path="/",
                             query_keys=(), status_code=200, request_headers=(("Authorization", "Bearer x"),),
                             response_headers=(), response_mime="", response_body=f'"{JWT}"')
    assert not r.is_safely_redacted(leaky)
    r._steps = {name: (lambda ex: ex) for name in r._steps}  # every step silently skipped
    with pytest.raises(RedactionError):
        r.redact_exchange(leaky)
    with pytest.raises(RedactionError):  # header alone is enough to fail closed
        r.redact_exchange(leaky.model_copy(update={"response_body": "{}"}))
    assert r.redact_exchange(leaky.model_copy(update={"request_headers": (), "response_body": "{}"}))


def test_crash_during_persistence_leaks_nothing(ws: Path, monkeypatch: pytest.MonkeyPatch,
                                                caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    calls = {"n": 0}
    original = Repository.add_capture

    def flaky(self: Repository, *a: Any, **k: Any) -> int:
        calls["n"] += 1
        if calls["n"] == 3:
            raise sqlite3.OperationalError("disk I/O error")
        return original(self, *a, **k)

    monkeypatch.setattr(Repository, "add_capture", flaky)
    assert _run("init", "leak").exit_code == EXIT_OK
    r = _run("import", "a.har", "-p", "leak", "-l", "admin")
    assert r.exit_code == EXIT_ERROR and "database error (OperationalError)" in r.output
    _scan("log", caplog.text)
    _scan("db", (ws / ".trafficdiff" / "trafficdiff.db").read_bytes())  # rows written before the crash are redacted


def test_unexpected_crash_traceback_is_clean(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def crash(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("storage exploded")

    monkeypatch.setattr(Repository, "add_sightings", crash)
    assert _run("init", "leak").exit_code == EXIT_OK
    r = _run("import", "a.har", "-p", "leak", "-l", "admin")  # _run scans the traceback
    assert r.exit_code != EXIT_OK and isinstance(r.exception, RuntimeError)
    _scan("db", (ws / ".trafficdiff" / "trafficdiff.db").read_bytes())


def test_skipped_entry_warnings_never_echo_values(ws: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    bad = _entry("GET", "https://api.target.com/x", [], {"a": 1})
    bad["response"]["content"] = {"mimeType": "application/json", "encoding": "base64", "text": f"{C['password']}!!"}
    bad2 = _entry("GET", "https://api.target.com/y", [], {"a": 1})
    bad2["response"]["status"] = C["refresh"]
    (ws / "bad.har").write_text(json.dumps({"log": {"entries": [bad, bad2]}}))
    assert _run("init", "leak").exit_code == EXIT_OK
    r = _run("import", "bad.har", "-p", "leak", "-l", "admin")
    assert r.exit_code == EXIT_OK and "2 invalid" in r.output
    _scan("warnings", caplog.text)


def test_v12_passive_engine_outputs_leak_nothing(ws: Path) -> None:
    """v1.2: value-free passive facts in SQLite and every passive analyst output over the canary data."""
    assert _run("init", "leak").exit_code == EXIT_OK
    assert _run("import", "a.har", "-p", "leak", "-l", "admin").exit_code == EXIT_OK
    assert _run("import", "b.xml", "-p", "leak", "-l", "member").exit_code == EXIT_OK
    db = ws / ".trafficdiff" / "trafficdiff.db"
    conn = sqlite3.connect(db)
    facts = [r[0] for r in conn.execute("SELECT passive_facts FROM captures WHERE facts_version >= 1")]
    conn.close()
    assert facts and any(f != "{}" for f in facts)  # the extractor really ran on this data
    _scan("passive_facts", "\n".join(facts))
    outs = []
    for args in (
        ("status", "-p", "leak"), ("status", "-p", "leak", "--json", "--min-confidence", "low"),
        ("export", "-p", "leak", "--profile", "claude", "--min-confidence", "low", "--limit", "500"),
        ("export", "-p", "leak", "--profile", "claude", "-f", "json", "--min-confidence", "low", "--limit", "500"),
    ):
        r = _run(*args)
        assert r.exit_code == EXIT_OK, (args, r.output)
        outs.append(r.output)
    ids = sorted(set(re.findall(r"\bps_[0-9a-f]{16}\b", "\n".join(outs))))
    assert ids, "no passive findings on the canary data"
    for fid in ids:
        for extra in ((), ("--json",)):
            r = _run("show", fid, "-p", "leak", *extra)
            assert r.exit_code == EXIT_OK, r.output
            outs.append(r.output)
    r = _run("mark-reviewed", "-p", "leak", "--category", "cors", "--note", f"bearer {C['bearer']} {EMAIL}")
    assert r.exit_code == EXIT_OK
    outs.append(r.output)
    for i, out in enumerate(outs):
        _scan(f"passive output {i}", out)
    _scan("sqlite db", db.read_bytes())
