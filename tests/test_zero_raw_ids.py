"""v0.3.1: concrete path / query IDs never reach SQLite; resources stay distinguishable by keyed hash."""

import json
import shutil
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from trafficdiff import storage
from trafficdiff.cli import EXIT_OK, app
from trafficdiff.identity import has_raw_path_id, scrub_headers, scrub_url
from trafficdiff.storage import CaptureIn, Repository, StorageError, connect

ROOT = Path(__file__).resolve().parent.parent
INV_1, INV_2, ORDER = "987654321", "987654322", "55501234"
UUID = "6f1c2b8e-4a5d-4c3b-9e2f-1a2b3c4d5e6f"
HEX = "a3f9c2d4e5b6a7c8d9e0"
RAW_IDS = (INV_1, INV_2, ORDER, UUID, HEX)
runner = CliRunner()


# --- unit -------------------------------------------------------------------------------------

@pytest.mark.parametrize(("url", "expected"), [
    (f"https://api.target.com/api/invoices/{INV_1}", "https://api.target.com/api/invoices/{id}"),
    (f"https://api.target.com/u/{UUID}/files/{HEX}?x=1", "https://api.target.com/u/{id}/files/{id}?x={id}"),
    (f"https://api.target.com/o?order_id={ORDER}&sort=desc&page=", "https://api.target.com/o?order_id={id}&sort=desc&page="),
    (f"/api/invoices/{INV_1}#frag", "/api/invoices/{id}"),
    ("https://api.target.com/api/v2/users/me", "https://api.target.com/api/v2/users/me"),
    ("https://api.target.com/", "https://api.target.com/"),
    ("not a url", "not a url"),
])
def test_scrub_url(url: str, expected: str) -> None:
    assert scrub_url(url) == expected


def test_scrub_headers_only_touches_url_headers() -> None:
    headers = (("Referer", f"https://app.target.com/invoices/{INV_1}"), ("Location", f"/api/invoices/{INV_2}"),
               ("X-Trace", INV_1), ("Content-Type", "application/json"))
    out = scrub_headers(headers)
    assert out[0][1] == "https://app.target.com/invoices/{id}" and out[1][1] == "/api/invoices/{id}"
    assert out[2:] == headers[2:]


def test_has_raw_path_id() -> None:
    assert has_raw_path_id(f"/a/{INV_1}") and not has_raw_path_id("/a/{id}") and not has_raw_path_id("/api/v2")


def test_repository_scrubs_but_hashes_raw_path(tmp_path: Path) -> None:
    conn = connect(tmp_path / "t.db")
    repo = Repository(conn)
    pid = repo.create_project("p", "c")
    for inv in (INV_1, INV_2):
        repo.add_capture(pid, CaptureIn(
            role_label="A", source_file="f", method="GET", url=f"https://api.target.com/api/invoices/{inv}",
            host="api.target.com", path=f"/api/invoices/{inv}", query_keys=(), status_code=200,
            request_headers=(("Referer", f"https://api.target.com/x/{inv}"),), response_headers=(),
            response_mime="application/json", response_body="{}"))
    a, b = repo.list_captures(pid)
    assert a.path == b.path == "/api/invoices/{id}" and a.url == "https://api.target.com/api/invoices/{id}"
    assert a.concrete_resource_hash != b.concrete_resource_hash
    assert conn.execute("PRAGMA secure_delete").fetchone()[0] == 1
    conn.close()
    raw = (tmp_path / "t.db").read_bytes()
    assert INV_1.encode() not in raw and INV_2.encode() not in raw


# --- end-to-end ---------------------------------------------------------------------------------

def _entry(path: str, body: Any, status: int = 200, referer: str | None = None) -> dict[str, Any]:
    hdrs = [{"name": "Referer", "value": referer}] if referer else []
    return {"request": {"method": "GET", "url": f"https://api.target.com{path}", "headers": hdrs},
            "response": {"status": status,
                         "headers": [{"name": "Content-Type", "value": "application/json"},
                                     {"name": "Content-Location", "value": path}],
                         "content": {"mimeType": "application/json", "text": json.dumps(body)}}}


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    shutil.copy(ROOT / "config.yaml", tmp_path / "config.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    har = lambda es: json.dumps({"log": {"entries": es}})  # noqa: E731
    (tmp_path / "admin.har").write_text(har([
        _entry(f"/api/invoices/{INV_1}", {"amount": 5, "note": "x"}, referer=f"https://app.target.com/i/{INV_1}"),
        _entry(f"/api/invoices/{INV_2}", {"amount": 6, "note": "y"}),
        _entry(f"/api/orders?order_id={ORDER}", {"items": []}),
        _entry(f"/api/users/{UUID}/files/{HEX}", {"name": "f"}),
    ]))
    (tmp_path / "member.har").write_text(har([
        _entry(f"/api/invoices/{INV_1}", {"error": "denied"}, 403),
        _entry(f"/api/orders?order_id={ORDER}", {"items": []}),
        _entry(f"/api/users/{UUID}/files/{HEX}", {"name": "g", "extra": True}),
    ]))
    return tmp_path


def test_cli_no_raw_ids_in_db_and_analysis_still_works(ws: Path) -> None:
    run = lambda *a: runner.invoke(app, list(a))  # noqa: E731
    assert run("init", "p").exit_code == EXIT_OK
    assert run("import", "admin.har", "-p", "p", "-l", "admin").exit_code == EXIT_OK
    assert run("import", "member.har", "-p", "p", "-l", "member").exit_code == EXIT_OK
    inv = run("inventory", "-p", "p").output
    assert "/api/invoices/{id}" in inv and "/api/users/{id}/files/{id}" in inv and "4 endpoints" not in inv
    assert "    3  GET     api.target.com/api/invoices/{id}" in inv and "3 endpoints" in inv
    d = run("diff", "-p", "p", "--a", "admin", "--b", "member")
    assert d.exit_code == EXIT_OK and "/api/users/{id}/files/{id}" in d.output
    legacy = json.loads(run("matrix", "-p", "p", "--a", "admin", "--b", "member", "-f", "json").output)
    assert {r["endpoint"]: r["observation"] for r in legacy["rows"]}["api.target.com/api/invoices/{id}"] == \
        "access_diverged"
    m = json.loads(run("matrix", "-p", "p", "-f", "json").output)
    res = {r["endpoint"]: r for r in m["resources"]}["api.target.com/api/invoices/{id}"]
    assert res["resources_per_context"] == {"admin": 2, "member": 1}
    assert res["shared_resources"] == 1 and res["status_class_mismatches"] == 1
    orders = {r["endpoint"]: r for r in m["resources"]}["api.target.com/api/orders?order_id"]
    assert orders["shared_resources"] == 1
    assert run("export", "-p", "p", "-f", "json", "-o", "r.json").exit_code == EXIT_OK
    db = ws / ".trafficdiff" / "trafficdiff.db"
    conn = sqlite3.connect(db)
    hashes = [r[0] for r in conn.execute(
        "SELECT concrete_resource_hash FROM captures WHERE role_label='admin' AND path='/api/invoices/{id}'")]
    paths = [r[0] for r in conn.execute("SELECT path FROM captures")]
    conn.close()
    assert len(set(hashes)) == 2 and not any(has_raw_path_id(p) for p in paths)
    blobs = {"db": db.read_bytes(), "report": (ws / "r.json").read_bytes()}
    for name, blob in blobs.items():
        for raw_id in RAW_IDS:
            assert raw_id.encode() not in blob, (name, raw_id)


# --- v2 -> v3 migration ----------------------------------------------------------------------------

def _v2_db(path: Path) -> None:
    """A v0.3 (user_version 2) database holding raw IDs in url, path and a Referer header."""
    conn = connect(path)
    conn.execute("PRAGMA user_version = 2")
    conn.execute("INSERT INTO projects (name, config_path, created_at) VALUES ('p', 'c', 't')")
    for inv in (INV_1, INV_2):
        conn.execute(
            "INSERT INTO captures (project_id, role_label, source_file, method, url, host, path, status_code, "
            "request_headers, response_headers, imported_at) VALUES (1, 'A', 'f', 'GET', ?, 'api.target.com', ?, "
            "200, ?, '[]', 't')",
            (f"https://api.target.com/api/invoices/{inv}?order_id={ORDER}", f"/api/invoices/{inv}",
             json.dumps([["Referer", f"https://app.target.com/i/{inv}"]])),
        )
    conn.commit()
    conn.close()


def test_v2_database_is_scrubbed_on_open(tmp_path: Path) -> None:
    db = tmp_path / "v2.db"
    _v2_db(db)
    assert INV_1.encode() in db.read_bytes()
    conn = connect(db)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == storage.SCHEMA_VERSION == 4
    caps = Repository(conn).list_captures(1)
    assert [c.path for c in caps] == ["/api/invoices/{id}"] * 2
    assert caps[0].url == "https://api.target.com/api/invoices/{id}?order_id={id}"
    assert caps[0].request_headers == (("Referer", "https://app.target.com/i/{id}"),)
    assert len({c.concrete_resource_hash for c in caps}) == 2  # hashed from the raw path before scrubbing
    storage.migrate_v2_to_v3(conn)  # idempotent
    assert [c.concrete_resource_hash for c in Repository(conn).list_captures(1)] == [
        c.concrete_resource_hash for c in caps]
    conn.close()
    raw = db.read_bytes()
    for raw_id in (INV_1, INV_2, ORDER):
        assert raw_id.encode() not in raw  # secure_delete zeroes the old cell contents


def test_failed_v3_migration_rolls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "v2.db"
    _v2_db(db)

    def boom(_conn: sqlite3.Connection) -> None:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(storage, "_scrub_v3", boom)
    with pytest.raises(StorageError, match="v2 -> v3"):
        connect(db)
    raw = sqlite3.connect(db)
    assert raw.execute("PRAGMA user_version").fetchone()[0] == 2
    assert raw.execute("SELECT path FROM captures").fetchone()[0] == f"/api/invoices/{INV_1}"
    raw.close()
