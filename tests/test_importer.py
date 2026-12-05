import ast
import json
import logging
from pathlib import Path

import pytest

from trafficdiff.config import HostMatcher, ScopeConfig
from trafficdiff.importer import HarImportError, decode_content, import_har


@pytest.fixture
def matcher() -> HostMatcher:
    return HostMatcher(ScopeConfig(allowed_hosts=["target.com", "*.target.com"], allow_port_variation=True))


# --- happy path -------------------------------------------------------------

def test_valid_har_preserves_fields(fixtures_dir: Path, matcher: HostMatcher) -> None:
    res = import_har(fixtures_dir / "har_valid.har", matcher)
    assert (res.skipped_invalid, res.skipped_out_of_scope) == (0, 0)
    first, second = res.exchanges
    assert first.method == "GET"
    assert first.url == "https://api.target.com/api/users/42?b=2&a=1"
    assert first.host == "api.target.com"
    assert first.path == "/api/users/42"
    assert first.query_keys == ("a", "b")
    assert first.status_code == 200
    assert first.response_mime == "application/json"
    assert json.loads(first.response_body or "") == {"id": 42, "name": "Alice"}
    # duplicate headers (multiple Set-Cookie) are kept in order
    assert [v for k, v in first.response_headers if k == "Set-Cookie"] == ["sid=abc", "theme=dark"]
    assert second.method == "POST" and second.status_code == 201


def test_base64_body_decoded(fixtures_dir: Path, matcher: HostMatcher) -> None:
    (ex,) = import_har(fixtures_dir / "har_base64_valid.har", matcher).exchanges
    assert json.loads(ex.response_body or "") == {"id": 1, "city": "İzmir"}


# --- edge cases -------------------------------------------------------------

def test_missing_and_empty_content(fixtures_dir: Path, matcher: HostMatcher) -> None:
    res = import_har(fixtures_dir / "har_missing_content_text.har", matcher)
    assert res.skipped_invalid == 0
    missing, empty, no_content = res.exchanges
    assert missing.response_body is None and missing.status_code == 204
    assert empty.response_body == ""
    assert no_content.response_body is None and no_content.response_mime == ""


def test_corrupted_base64_skipped_with_warning(
    fixtures_dir: Path, matcher: HostMatcher, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="trafficdiff.importer"):
        res = import_har(fixtures_dir / "har_corrupted_base64.har", matcher)
    assert res.skipped_invalid == 1
    assert [e.path for e in res.exchanges] == ["/api/good"]
    assert any("base64" in r.getMessage() for r in caplog.records)


def test_decode_content_variants() -> None:
    assert decode_content(None) is None
    assert decode_content({"mimeType": "x"}) is None
    assert decode_content({"text": "hi"}) == "hi"
    assert decode_content({"text": "aGk=", "encoding": "base64"}) == "hi"
    with pytest.raises(ValueError):
        decode_content({"text": "a", "encoding": "base64"})


@pytest.mark.parametrize("text", ["not json", "[]", '{"log": {}}'])
def test_non_har_raises(tmp_path: Path, matcher: HostMatcher, text: str) -> None:
    p = tmp_path / "x.har"
    p.write_text(text, encoding="utf-8")
    with pytest.raises(HarImportError):
        import_har(p, matcher)


def test_malformed_entry_skipped(tmp_path: Path, matcher: HostMatcher) -> None:
    p = tmp_path / "x.har"
    p.write_text(json.dumps({"log": {"entries": [
        "junk",
        {"request": {"method": "GET"}, "response": {"status": 200}},
        {"request": {"method": "GET", "url": "https://target.com/"}, "response": {"status": "200"}},
    ]}}), encoding="utf-8")
    res = import_har(p, matcher)
    assert res.skipped_invalid == 3 and res.exchanges == ()


# --- security-critical: scope ----------------------------------------------

def test_scope_allowed_hosts(fixtures_dir: Path, matcher: HostMatcher) -> None:
    res = import_har(fixtures_dir / "scope_target_com.har", matcher)
    assert res.skipped_out_of_scope == 0
    assert [e.host for e in res.exchanges] == ["target.com", "api.target.com", "a.b.target.com", "target.com"]


def test_scope_suffix_attacks_dropped(fixtures_dir: Path, matcher: HostMatcher) -> None:
    res = import_har(fixtures_dir / "scope_evil_suffix.har", matcher)
    assert res.skipped_out_of_scope == 5
    assert [e.url for e in res.exchanges] == ["https://api.target.com/api/users"]


def test_port_variation_disabled_drops_port(fixtures_dir: Path) -> None:
    strict = HostMatcher(ScopeConfig(allowed_hosts=["target.com", "*.target.com"], allow_port_variation=False))
    res = import_har(fixtures_dir / "scope_target_com.har", strict)
    assert res.skipped_out_of_scope == 1
    assert len(res.exchanges) == 3


def test_importer_is_pure() -> None:
    src = Path(__file__).resolve().parents[1] / "src" / "trafficdiff" / "importer.py"
    tree = ast.parse(src.read_text(encoding="utf-8"))
    imported = {
        n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module
    } | {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert not any("redactor" in m or "storage" in m for m in imported)
