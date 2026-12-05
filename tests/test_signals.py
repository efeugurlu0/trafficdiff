"""Passive review signals: identifier overlap (hashed) and mass-assignment surface."""

import json
import shutil
import sqlite3
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from trafficdiff.cli import EXIT_OK, EXIT_USAGE, app
from trafficdiff.exporter import SIGNALS_BUDGET_SHARE, export_report
from trafficdiff.importer import CapturedExchange
from trafficdiff.signals import (
    IdentifierOverlap,
    MassAssignmentCandidate,
    ReviewSignals,
    Sighting,
    body_key_paths,
    extract_identifiers,
    hash_identifier,
    hashed_sightings,
    identifier_overlap,
    is_high_entropy_token,
    keep_signals,
    leaf_name,
    mass_assignment_candidates,
    render_signals_json,
    render_signals_md,
    resource_family,
)
from trafficdiff.storage import Repository, connect

ROOT = Path(__file__).resolve().parent.parent
A_UUID = "6f1c2b8e-4a5d-4c3b-9e2f-1a2b3c4d5e6f"
B_UUID = "0a9b8c7d-6e5f-4a3b-8c1d-2e3f4a5b6c7d"
ALICE = "Alice.Signals@Example.test"
CANARY = "CANARY-ALICE-7731"
TOKEN = "q8Zr2LmX9vB4nT7kW1sY6pD3"
SECRET = "sk-live-signal-secret-123456"
runner = CliRunner()


def _ex(method: str, path: str, resp: Any = None, status: int = 200,
        key_paths: tuple[str, ...] = ()) -> CapturedExchange:
    return CapturedExchange(
        method=method, url=f"https://api.target.com{path}", host="api.target.com", path=path, query_keys=(),
        status_code=status, request_headers=(), response_headers=(), response_mime="application/json",
        response_body=None if resp is None else json.dumps(resp), request_key_paths=key_paths,
    )


# --- extraction ------------------------------------------------------------------------------

def test_extract_identifiers_kinds_and_paths() -> None:
    body = json.dumps({
        "id": A_UUID, "contact": {"email": ALICE}, "note": f"see {CANARY}", "ref": TOKEN,
        "apiToken": SECRET, "jwt": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.", "count": 1234567890,
        "items": [{"owner": ALICE}], ALICE: True,
    })
    ids = extract_identifiers(body, [CANARY], lambda k: "token" in k.lower())
    got = {(i.kind, i.value, i.path) for i in ids}
    assert ("uuid", A_UUID, "$.id") in got
    assert ("email", ALICE.lower(), "$.contact.email") in got
    assert ("email", ALICE.lower(), "$.items[].owner") in got
    assert ("email", ALICE.lower(), "$") in got  # found in a key name
    assert ("marker", CANARY, "$.note") in got
    assert ("token", TOKEN, "$.ref") in got
    assert all(SECRET not in i.value for i in ids)  # sensitive key skipped
    assert not any(i.kind == "token" and i.value.startswith("eyJ") for i in ids)
    assert all(ALICE not in i.path and ALICE.lower() not in i.path for i in ids)  # key paths are value-free


def test_extract_from_text_and_empty() -> None:
    assert extract_identifiers(None) == [] and extract_identifiers("") == []
    ids = extract_identifiers(f"<p>{ALICE} {A_UUID}</p>")
    assert {(i.kind, i.path) for i in ids} == {("email", "$"), ("uuid", "$")}


def test_high_entropy_token_heuristic() -> None:
    assert is_high_entropy_token(TOKEN)
    for value in ("aaaaaaaaaaaaaaaaaaaa1", "short1a", "only-letters-here-long", "12345678901234567890",
                  "eyJhbGciOiJIUzI1NiJ9abc", "has space q8Zr2LmX9vB4nT7k"):
        assert not is_high_entropy_token(value), value


def test_hashing_is_keyed_and_value_free() -> None:
    k1, k2 = b"k" * 32, b"j" * 32
    assert hash_identifier(k1, "email", "x@y.test") == hash_identifier(k1, "email", "x@y.test")
    assert hash_identifier(k1, "email", "x@y.test") != hash_identifier(k2, "email", "x@y.test")
    assert hash_identifier(k1, "email", "x@y.test") != hash_identifier(k1, "marker", "x@y.test")
    triples = hashed_sightings(k1, extract_identifiers(json.dumps({"e": ALICE})))
    assert triples and all(ALICE.lower() not in "".join(t) for t in triples)
    assert all(len(h) == 32 for _, h, _ in triples)


# --- overlap ---------------------------------------------------------------------------------

def test_identifier_overlap_requires_2xx_on_both_sides() -> None:
    s = [
        Sighting("A", 200, "GET h/me", "email", "h1", "$.email"),
        Sighting("B", 200, "GET h/users/{id}", "email", "h1", "$.email"),
        Sighting("B", 200, "GET h/feed", "email", "h1", "$.items[].author"),
        Sighting("A", 200, "GET h/me", "uuid", "h2", "$.id"),
        Sighting("B", 403, "GET h/admin", "uuid", "h2", "$.id"),       # B denied: not an overlap
        Sighting("A", 500, "GET h/x", "uuid", "h3", "$"),              # A error body: not a source
        Sighting("B", 200, "GET h/y", "uuid", "h3", "$"),
        Sighting("B", 200, "GET h/me", "uuid", "h4", "$.id"),          # B only
        Sighting("C", 200, "GET h/z", "email", "h1", "$"),             # other role ignored
    ]
    (o,) = identifier_overlap(s, "A", "B")
    assert (o.ref, o.kind, o.a_endpoints) == ("h1", "email", ("GET h/me",))
    assert o.b_endpoints == ("GET h/feed", "GET h/users/{id}")
    assert o.b_paths == ("$.email", "$.items[].author")


def test_overlap_order_markers_first() -> None:
    s = [Sighting(r, 200, "GET h/e", k, h, "$") for r in ("A", "B")
         for k, h in (("uuid", "u1"), ("marker", "m1"), ("token", "t1"), ("email", "e1"))]
    assert [o.kind for o in identifier_overlap(s, "A", "B")] == ["marker", "email", "uuid", "token"]


# --- key paths / mass assignment -----------------------------------------------------------------

def test_body_key_paths_json_form_multipart() -> None:
    assert body_key_paths(json.dumps({"user": {"name": "x", "role": "y"}, "tags": [{"k": 1}]})) == (
        "$.tags", "$.tags[].k", "$.user", "$.user.name", "$.user.role")
    assert body_key_paths("name=x&user%5Brole%5D=admin", "application/x-www-form-urlencoded") == (
        "$.name", "$.user[role]")
    mp = '--b\r\nContent-Disposition: form-data; name="plan"\r\n\r\npro\r\n--b--\r\n'
    assert body_key_paths(mp, "multipart/form-data; boundary=b") == ("$.plan",)
    assert body_key_paths(None) == () and body_key_paths("just text") == ()
    assert body_key_paths(json.dumps({ALICE: 1})) == ("$.[EMAIL]",)


def test_leaf_name_and_family() -> None:
    assert leaf_name("$.user[role]") == "role" and leaf_name("$.data.is_admin") == "isadmin"
    assert leaf_name("$.items[].isAdmin") == "isadmin" and leaf_name("$") == ""
    assert resource_family(_ex("PATCH", f"/api/users/{A_UUID}")) == "api.target.com/api/users"
    assert resource_family(_ex("POST", "/api/users")) == "api.target.com/api/users"
    assert resource_family(_ex("GET", "/api/users/1/settings")) == "api.target.com/api/users/{id}/settings"
    gql = _ex("POST", "/graphql").model_copy(update={"graphql_operation": "Op"})
    assert resource_family(gql) is None


def test_mass_assignment_candidates() -> None:
    exchanges = [
        _ex("GET", "/api/users/1", {"id": 1, "role": "member", "is_admin": False, "name": "x",
                                    "org": {"tenantId": 5}, "perms": [{"permissions": []}]}),
        _ex("GET", "/api/users/2", {"id": 2, "role": "member"}),
        _ex("PATCH", "/api/users/1", key_paths=("$.name", "$.role")),
        _ex("GET", "/api/billing", {"plan": "pro", "balance": 3}),      # no writes captured: skipped
        _ex("GET", "/api/teams/1", {"tier": "x"}, status=403),            # not 2xx: skipped
        _ex("POST", "/api/teams", key_paths=("$.name",)),
    ]
    got = {(c.family, c.field_path): c for c in mass_assignment_candidates(exchanges)}
    assert set(got) == {
        ("api.target.com/api/users", "$.is_admin"),
        ("api.target.com/api/users", "$.org.tenantId"),
        ("api.target.com/api/users", "$.perms[].permissions"),
        ("api.target.com/api/users", "$.role"),
    }
    role = got[("api.target.com/api/users", "$.role")]
    assert role.sent_in_write and role.read_endpoints == ("GET api.target.com/api/users/{id}",)
    assert role.write_endpoints == ("PATCH api.target.com/api/users/{id}",)
    assert not got[("api.target.com/api/users", "$.is_admin")].sent_in_write
    ordered = mass_assignment_candidates(exchanges)
    assert [c.sent_in_write for c in ordered] == sorted(c.sent_in_write for c in ordered)
    assert mass_assignment_candidates(exchanges, fields=["name"])[0].field_path == "$.name"


# --- rendering / budget ---------------------------------------------------------------------------

def _signals(n_overlap: int = 2, n_mass: int = 2) -> ReviewSignals:
    return ReviewSignals(
        "A", "B",
        tuple(IdentifierOverlap(f"{i:012x}", "email", ("GET h/me",), (f"GET h/u{i}",), ("$.email",))
              for i in range(n_overlap)),
        tuple(MassAssignmentCandidate("h/api/users", f"$.role{i}", ("GET h/api/users/{id}",),
                                      ("PATCH h/api/users/{id}",), False) for i in range(n_mass)),
    )


def test_render_md_and_json_are_neutral() -> None:
    md = render_signals_md(_signals())
    assert "# Review signals" in md and "Cross-role identifier overlap" in md and "Mass assignment surface" in md
    doc = json.loads(render_signals_json(_signals()))
    assert len(doc["cross_role_identifier_overlap"]) == 2 and len(doc["mass_assignment_surface"]) == 2
    for text in (md, json.dumps(doc)):
        low = text.lower()
        assert "vulnerable" not in low and "confirmed" not in low and "idor" not in low
    assert "None observed." in render_signals_md(_signals(0, 0))


def test_keep_signals_priority() -> None:
    kept = keep_signals(_signals(2, 2), 3)
    assert (len(kept.overlaps), len(kept.mass_assignment), kept.omitted) == (2, 1, 1)
    assert len(keep_signals(_signals(2, 2), 0)) == 0 and keep_signals(_signals(2, 2), 9).omitted == 0


def _row(i: int) -> Any:
    from trafficdiff.storage import AnomalyRow
    return AnomalyRow(i, 1, f"{i:016x}", None, "GET", f"h/e{i}", "A", "B", "structural_anomaly", "high",
                      ("key_presence",), ("$.a",), "key_presence at $.a " * 10, "{}" * 50, "limits",
                      1, "t", "t", False, None)


@pytest.mark.parametrize("fmt", ["md", "json"])
def test_export_signals_capped_and_findings_not_starved(fmt: str) -> None:
    rows = [_row(i) for i in range(6)]
    budget = 8000
    plain = export_report(rows, "p", fmt, budget=budget)  # type: ignore[arg-type]
    text = export_report(rows, "p", fmt, budget=budget, signals=_signals(300, 300))  # type: ignore[arg-type]
    assert len(text) <= budget
    assert len(text) - len(plain) <= int(budget * SIGNALS_BUDGET_SHARE) + 5
    if fmt == "json":
        doc = json.loads(text)
        assert doc["count"] == json.loads(plain)["count"] and doc["review_signals"]["omitted"] > 0
    else:
        assert "signals omitted (budget)" in text


def test_export_empty_signals_adds_nothing() -> None:
    rows = [_row(1)]
    assert export_report(rows, "p", "json", signals=_signals(0, 0)) == export_report(rows, "p", "json")


# --- storage ---------------------------------------------------------------------------------

def test_storage_sightings_and_key(tmp_path: Path) -> None:
    from trafficdiff.storage import CaptureIn
    db = tmp_path / "s.db"
    conn = connect(db)
    repo = Repository(conn)
    pid = repo.create_project("p", "c")
    key = repo.identifier_key(pid)
    assert len(key) == 32 and repo.identifier_key(pid) == key
    cid = repo.add_capture(pid, CaptureIn("A", "f", "GET", "u", "h", "/", (), 200, (), (), "", None,
                                          graphql_operation="Op", request_key_paths=("$.a",)))
    assert repo.add_sightings(pid, cid, [("email", "h1", "$.e"), ("email", "h1", "$.e")]) == 1
    assert repo.add_sightings(pid, cid, []) == 0
    (s,) = repo.list_sightings(pid)
    assert (s.role_label, s.status_code, s.kind, s.id_hash) == ("A", 200, "email", "h1")
    (cap,) = repo.list_captures(pid)
    assert cap.graphql_operation == "Op" and cap.request_key_paths == ("$.a",)
    conn.close()
    again = connect(db)
    assert Repository(again).identifier_key(pid) == key
    again.close()


def test_existing_v1_database_gets_extensions(tmp_path: Path) -> None:
    from trafficdiff import storage
    db = tmp_path / "old.db"
    raw = sqlite3.connect(db)
    raw.executescript(storage._SCHEMA_V1 + "PRAGMA user_version = 1;")
    raw.execute("INSERT INTO projects (name, config_path, created_at) VALUES ('p', 'c', 't')")
    raw.execute("INSERT INTO captures (project_id, role_label, source_file, method, url, host, path, status_code, "
                "request_headers, response_headers, imported_at) VALUES (1,'A','f','GET','u','h','/',200,'[]','[]','t')")
    raw.commit()
    raw.close()
    conn = connect(db)
    (cap,) = Repository(conn).list_captures(1)
    assert cap.graphql_operation is None and cap.request_key_paths == ()
    assert cap.endpoint_identity == "/" and cap.concrete_resource_hash  # v1 -> v2 backfill
    assert conn.execute("PRAGMA user_version").fetchone()[0] == storage.SCHEMA_VERSION
    conn.close()


# --- end-to-end: zero raw PII in SQLite and reports ---------------------------------------------------

def _entry(method: str, path: str, resp: Any, status: int = 200, body: Any = None) -> dict[str, Any]:
    req: dict[str, Any] = {"method": method, "url": f"https://api.target.com{path}", "headers": []}
    if body is not None:
        req["postData"] = {"mimeType": "application/json", "text": json.dumps(body)}
    return {"request": req, "response": {
        "status": status, "headers": [{"name": "Content-Type", "value": "application/json"}],
        "content": {"mimeType": "application/json", "text": json.dumps(resp)}}}


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cfg = yaml.safe_load((ROOT / "config.yaml").read_text())
    cfg["signals"] = {"identifier_markers": [CANARY]}
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(cfg))
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    alice = {"id": A_UUID, "email": ALICE, "role": "admin", "isAdmin": True, "plan": "pro",
             "bio": f"hi {CANARY}", "apiToken": SECRET, "ref": TOKEN}
    har = lambda entries: json.dumps({"log": {"version": "1.2", "entries": entries}})  # noqa: E731
    (tmp_path / "a.har").write_text(har([
        _entry("GET", f"/api/users/{A_UUID}", alice),
        _entry("PATCH", f"/api/users/{A_UUID}", {"ok": True}, body={"displayName": "Alice", "bio": "x"}),
    ]))
    (tmp_path / "b.har").write_text(har([
        _entry("GET", f"/api/users/{A_UUID}", alice),                                    # A's profile, 200
        _entry("GET", f"/api/users/{B_UUID}", {"id": B_UUID, "email": "bob@example.test", "role": "member"}),
        _entry("GET", "/api/feed", {"items": [{"author": ALICE}]}),
        _entry("GET", "/api/admin/audit", {"error": f"denied for {ALICE}"}, status=403),
    ]))
    run = lambda *a: runner.invoke(app, list(a))  # noqa: E731
    assert run("init", "s").exit_code == EXIT_OK
    assert run("import", "a.har", "-p", "s", "-l", "A").exit_code == EXIT_OK
    assert run("import", "b.har", "-p", "s", "-l", "B").exit_code == EXIT_OK
    return tmp_path


def test_signals_command_end_to_end(ws: Path) -> None:
    r = runner.invoke(app, ["signals", "-p", "s", "--a", "A", "--b", "B", "-f", "json"])
    assert r.exit_code == EXIT_OK, r.output
    doc = json.loads(r.output)
    overlaps = doc["cross_role_identifier_overlap"]
    kinds = [o["kind"] for o in overlaps]
    assert kinds == ["marker", "email", "uuid", "token"]
    email = overlaps[1]
    assert email["role_b_endpoints"] == ["GET api.target.com/api/feed", "GET api.target.com/api/users/{id}"]
    assert "GET api.target.com/api/admin/audit" not in json.dumps(doc)  # 403 never counts
    fields = {(m["field"], m["observed_in_write_body"]) for m in doc["mass_assignment_surface"]}
    assert fields == {("$.role", False), ("$.isAdmin", False), ("$.plan", False)}
    md = runner.invoke(app, ["signals", "-p", "s", "--a", "A", "--b", "B"]).output
    assert "Cross-role identifier overlap" in md
    out = runner.invoke(app, ["signals", "-p", "s", "--a", "A", "--b", "B", "-o", "sig.md"])
    assert out.exit_code == EXIT_OK and "4 identifier overlap, 3 mass-assignment candidates" in out.output
    assert runner.invoke(app, ["signals", "-p", "s", "--a", "A", "--b", "A"]).exit_code == EXIT_USAGE
    d = runner.invoke(app, ["diff", "-p", "s", "--a", "A", "--b", "B"])
    assert "review signals: 4 identifier overlap, 3 mass-assignment candidates" in d.output


def test_zero_raw_pii_in_sqlite_and_reports(ws: Path) -> None:
    run = lambda *a: runner.invoke(app, list(a))  # noqa: E731
    assert run("diff", "-p", "s", "--a", "A", "--b", "B").exit_code == EXIT_OK
    assert run("export", "-p", "s", "-f", "md", "-o", "r.md").exit_code == EXIT_OK
    assert run("export", "-p", "s", "-f", "json", "-o", "r.json").exit_code == EXIT_OK
    assert run("signals", "-p", "s", "--a", "A", "--b", "B", "-f", "json", "-o", "s.json").exit_code == EXIT_OK
    conn = sqlite3.connect(ws / ".trafficdiff" / "trafficdiff.db")
    dump = "\n".join(conn.iterdump())
    sightings = conn.execute("SELECT kind, id_hash, json_path FROM identifier_sightings").fetchall()
    conn.close()
    for raw in (ALICE, ALICE.lower(), SECRET, "bob@example.test", "Alice\""):  # PII / secrets
        assert raw not in dump, raw
    every = (ALICE, ALICE.lower(), CANARY, SECRET, A_UUID, B_UUID, TOKEN, "bob@example.test")
    assert sightings and all(raw not in "".join(r) for r in sightings for raw in every)  # hashes only
    reports = [(ws / n).read_text() for n in ("r.md", "r.json", "s.json")]
    for text in reports:
        for raw in (ALICE, ALICE.lower(), SECRET, "bob@example.test"):
            assert raw not in text, raw
    md_signals = reports[0][reports[0].index("## Review signals"):]
    json_signals = json.dumps(json.loads(reports[1])["review_signals"])
    for text in (md_signals, json_signals, reports[2]):  # signal sections never echo any identifier value
        for raw in every:
            assert raw not in text, raw
    rj = json.loads(reports[1])
    sig = rj["review_signals"]  # capped at 15% of the default 8,000-char budget
    assert sig["cross_role_identifier_overlap"] and sig["omitted"] > 0
    assert len(sig["cross_role_identifier_overlap"]) + len(sig["mass_assignment_surface"]) + sig["omitted"] == 7
    no_sig = run("export", "-p", "s", "-f", "json", "--no-signals", "-o", "n.json")
    assert no_sig.exit_code == EXIT_OK and "review_signals" not in json.loads((ws / "n.json").read_text())


def test_request_body_values_never_stored(ws: Path) -> None:
    conn = sqlite3.connect(ws / ".trafficdiff" / "trafficdiff.db")
    rows = conn.execute("SELECT method, request_key_paths FROM captures WHERE method = 'PATCH'").fetchall()
    dump = "\n".join(conn.iterdump())
    conn.close()
    assert rows == [("PATCH", json.dumps(["$.bio", "$.displayName"]))]
    assert '"displayName": "Alice"' not in dump and "\"Alice\"" not in dump
