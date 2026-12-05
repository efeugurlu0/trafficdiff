"""Config-driven noise filtering: ignore_paths, ignore_json_paths, ignore_identifiers."""

import json
import shutil
import sqlite3
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from trafficdiff.cli import EXIT_OK, EXIT_USAGE, app
from trafficdiff.config import ConfigError, NoiseConfig, load_config
from trafficdiff.dedup import signature_of
from trafficdiff.differ import diff_roles
from trafficdiff.importer import CapturedExchange
from trafficdiff.noise import NoiseFilter
from trafficdiff.signals import Sighting, hash_identifier, identifier_overlap

ROOT = Path(__file__).resolve().parent.parent
TENANT = "7d0c1b2a-3e4f-4a5b-8c6d-9e0f1a2b3c4d"
runner = CliRunner()


def _ex(path: str, body: Any, status: int = 200) -> CapturedExchange:
    return CapturedExchange(
        method="GET", url=f"https://api.target.com{path}", host="api.target.com", path=path, query_keys=(),
        status_code=status, request_headers=(), response_headers=(), response_mime="application/json",
        response_body=json.dumps(body),
    )


# --- config --------------------------------------------------------------------------------------

def test_defaults_suppress_nothing() -> None:
    f = NoiseFilter()
    assert not f.active
    assert not f.ignores_path("/static/app.js") and not f.ignores_json_path("$.meta.requestId")
    assert f.identifier_hashes(b"k" * 32) == frozenset()
    assert load_config(ROOT / "config.yaml").noise == NoiseConfig()


@pytest.mark.parametrize("noise", [
    {"ignore_paths": ["re:("]},
    {"ignore_paths": [" "]},
    {"ignore_json_paths": ["$"]},
    {"ignore_json_paths": ["*"]},
    {"ignore_json_paths": [""]},
    {"ignore_identifiers": [" "]},
    {"ignore_everything": True},
])
def test_invalid_noise_config_rejected(tmp_path: Path, noise: dict[str, Any]) -> None:
    data = yaml.safe_load((ROOT / "config.yaml").read_text())
    data["noise"] = noise
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump(data))
    with pytest.raises(ConfigError):
        load_config(p)


def test_identifiers_deduplicated_and_stripped() -> None:
    assert NoiseConfig(ignore_identifiers=[" org-1 ", "org-1"]).ignore_identifiers == ["org-1"]


# --- path matching -------------------------------------------------------------------------------

@pytest.mark.parametrize(("path", "ignored"), [
    ("/static/app.js", True), ("/static/css/x.css", True), ("/img/logo.png", True),
    ("/api/v2/telemetry/batch", True), ("/api/users/1", False), ("/STATIC/app.js", False),
    ("/api/telemetry", False), ("/", False),
])
def test_ignore_paths(path: str, ignored: bool) -> None:
    f = NoiseFilter(NoiseConfig(ignore_paths=["/static/*", "*.png", "re:^/api/v[0-9]+/telemetry"]))
    assert f.ignores_path(path) is ignored


@pytest.mark.parametrize(("path", "ignored"), [
    ("$.meta.timestamp", True), ("$.meta.timestamp.nanos", True), ("$.meta.timestampx", False),
    ("$.x.meta.timestamp", False), ("$.requestId", True), ("$.a.b.requestId", True),
    ("$.items[].requestId", True), ("$.items[].etag", True), ("$.items[].etag.v", True),
    ("$.items", False), ("$.items[]", False), ("$.requestIdx", False), ("status", False),
    ("header.x-request-id", False), ("$", False),
])
def test_ignore_json_paths(path: str, ignored: bool) -> None:
    f = NoiseFilter(NoiseConfig(ignore_json_paths=["meta.timestamp", "*.requestId", "$.items[].etag"]))
    assert f.ignores_json_path(path) is ignored


def test_ignored_parent_covers_whole_subtree() -> None:
    f = NoiseFilter(NoiseConfig(ignore_json_paths=["debug"]))
    assert f.ignores_json_path("$.debug") and f.ignores_json_path("$.debug[].trace.id")
    assert not f.ignores_json_path("$.debugger")


# --- differ integration --------------------------------------------------------------------------

def test_structural_diff_ignores_configured_paths() -> None:
    a = [_ex("/api/x", {"id": 1, "meta": {"requestId": "r1", "trace": {"a": 1}}, "secret_flag": True})]
    b = [_ex("/api/x", {"id": 2, "meta": {"trace": "flat"}})]
    plain = diff_roles(a, b)[0]
    f = NoiseFilter(NoiseConfig(ignore_json_paths=["*.requestId", "meta.trace"]))
    (filtered,) = diff_roles(a, b, ignore=f.ignores_json_path)
    assert "$.meta.requestId" in plain.diff_paths and "$.meta.trace" in plain.diff_paths
    assert filtered.diff_paths == ("$.id", "$.secret_flag")
    assert filtered.classification == "structural_anomaly"  # the remaining key_presence still counts
    assert signature_of(filtered) != signature_of(plain)


def test_endpoint_with_only_noise_produces_no_finding() -> None:
    a = [_ex("/api/x", {"meta": {"requestId": "r1"}})]
    b = [_ex("/api/x", {"meta": {}})]
    f = NoiseFilter(NoiseConfig(ignore_json_paths=["*.requestId"]))
    assert diff_roles(a, b) and diff_roles(a, b, ignore=f.ignores_json_path) == []


def test_status_changes_are_never_filtered() -> None:
    f = NoiseFilter(NoiseConfig(ignore_json_paths=["*.x"]))
    (d,) = diff_roles([_ex("/a", {"x": 1})], [_ex("/a", {}, 403)], ignore=f.ignores_json_path)
    assert d.anomaly_types == ("status_code",)


# --- identifier suppression ----------------------------------------------------------------------

def test_shared_identifier_suppressed_by_keyed_hash() -> None:
    key = b"p" * 32
    shared = hash_identifier(key, "uuid", TENANT)
    other = hash_identifier(key, "email", "x@y.test")
    sightings = [Sighting(r, 200, "GET /e", k, h, "$.id") for r in ("A", "B") for k, h in
                 (("uuid", shared), ("email", other))]
    ignored = NoiseFilter(NoiseConfig(ignore_identifiers=[TENANT.upper()])).identifier_hashes(key)
    assert shared in ignored and TENANT not in "".join(ignored)
    assert {o.kind for o in identifier_overlap(sightings, "A", "B")} == {"uuid", "email"}
    assert [o.kind for o in identifier_overlap(sightings, "A", "B", ignored)] == ["email"]
    assert NoiseFilter(NoiseConfig(ignore_identifiers=[TENANT])).identifier_hashes(b"q" * 32).isdisjoint(ignored)


# --- CLI end-to-end ------------------------------------------------------------------------------

def _entry(path: str, body: Any, status: int = 200) -> dict[str, Any]:
    return {"request": {"method": "GET", "url": f"https://api.target.com{path}", "headers": []},
            "response": {"status": status, "headers": [{"name": "Content-Type", "value": "application/json"}],
                         "content": {"mimeType": "application/json", "text": json.dumps(body)}}}


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    shutil.copy(ROOT / "config.yaml", tmp_path / "config.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    har = lambda es: json.dumps({"log": {"entries": es}})  # noqa: E731
    (tmp_path / "a.har").write_text(har([
        _entry("/api/org", {"tenantId": TENANT, "meta": {"requestId": "r-a"}, "name": "x"}),
        _entry("/static/app.js", {"v": 1}),
        _entry("/api/telemetry", {"ok": True}),
    ]))
    (tmp_path / "b.har").write_text(har([
        _entry("/api/org", {"tenantId": TENANT, "meta": {}, "name": "x"}),
        _entry("/api/telemetry", {"ok": True}, 403),
    ]))
    return tmp_path


def _set_noise(ws: Path, **noise: list[str]) -> None:
    data = yaml.safe_load((ws / "config.yaml").read_text())
    data["noise"] = noise
    (ws / "config.yaml").write_text(yaml.safe_dump(data))


def _run(*args: str) -> Any:
    return runner.invoke(app, list(args))


def test_cli_noise_rules(ws: Path) -> None:
    _set_noise(ws, ignore_paths=["/static/*"], ignore_json_paths=["*.requestId"], ignore_identifiers=[TENANT])
    assert _run("init", "n").exit_code == EXIT_OK
    out = _run("import", "a.har", "-p", "n", "-l", "A")
    assert out.exit_code == EXIT_OK and "imported 2 exchanges" in out.output and "1 ignored by noise rules" in out.output
    assert "ignored" not in _run("import", "b.har", "-p", "n", "-l", "B").output
    d = _run("diff", "-p", "n", "--a", "A", "--b", "B")
    assert "/api/org" not in d.output  # only the ignored requestId and a value differed
    sig = json.loads(_run("signals", "-p", "n", "--a", "A", "--b", "B", "-f", "json").output)
    assert sig["cross_role_identifier_overlap"] == []
    conn = sqlite3.connect(ws / ".trafficdiff" / "trafficdiff.db")
    stored = " ".join(str(v) for row in conn.execute("SELECT * FROM identifier_sightings") for v in row)
    conn.close()
    assert stored and TENANT not in stored and TENANT.upper() not in stored


def test_noise_rules_apply_to_already_imported_data(ws: Path) -> None:
    assert _run("init", "n").exit_code == EXIT_OK
    _run("import", "a.har", "-p", "n", "-l", "A")
    _run("import", "b.har", "-p", "n", "-l", "B")
    before = json.loads(_run("matrix", "-p", "n", "--a", "A", "--b", "B", "-f", "json").output)
    assert any("telemetry" in r["endpoint"] for r in before["rows"])
    sig = json.loads(_run("signals", "-p", "n", "--a", "A", "--b", "B", "-f", "json").output)
    assert [o["kind"] for o in sig["cross_role_identifier_overlap"]] == ["uuid"]
    _set_noise(ws, ignore_paths=["re:telemetry$"], ignore_identifiers=[TENANT])
    after = json.loads(_run("matrix", "-p", "n", "--a", "A", "--b", "B", "-f", "json").output)
    assert not any("telemetry" in r["endpoint"] for r in after["rows"])
    sig = json.loads(_run("signals", "-p", "n", "--a", "A", "--b", "B", "-f", "json").output)
    assert sig["cross_role_identifier_overlap"] == []


def test_bad_noise_config_is_usage_error(ws: Path) -> None:
    _set_noise(ws, ignore_paths=["re:["])
    assert _run("init", "n").exit_code == EXIT_USAGE
