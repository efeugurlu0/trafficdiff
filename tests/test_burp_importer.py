"""Burp Suite "Save items" XML importer: parsing, XML safety, CLI wiring and redaction."""

import base64
import gzip
import shutil
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from trafficdiff.cli import EXIT_ERROR, EXIT_OK, EXIT_USAGE, app
from trafficdiff.config import HostMatcher, ScopeConfig
from trafficdiff.importer import (
    BurpImportError,
    CaptureImportError,
    check_doctype,
    detect_format,
    import_burp_xml,
    import_capture,
    strip_prolog,
)

ROOT = Path(__file__).resolve().parent.parent
JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJidXJwLXN5bnRoZXRpYyJ9.YnVycC1zeW50aGV0aWMtc2ln"
BURP_SECRETS = (JWT, "burp.alice@example.test", "burp-hunter2", "burpS3cr3tSynthetic", "burp-synthetic-api-key")
runner = CliRunner()


@pytest.fixture
def matcher() -> HostMatcher:
    return HostMatcher(ScopeConfig(allowed_hosts=["target.com", "*.target.com"]))


def _item(url: str, req: bytes, resp: bytes | None, b64: bool = True, method: str = "GET") -> str:
    enc = (lambda b: base64.b64encode(b).decode()) if b64 else (lambda b: b.decode())
    flag = "true" if b64 else "false"
    response = f'<response base64="{flag}"><![CDATA[{enc(resp)}]]></response>' if resp is not None else ""
    return (f"<item><url><![CDATA[{url}]]></url><method>{method}</method>"
            f'<request base64="{flag}"><![CDATA[{enc(req)}]]></request><status>200</status>{response}</item>')


def _xml(tmp_path: Path, *items: str, name: str = "x.xml") -> Path:
    p = tmp_path / name
    # bytes, not write_text: Windows text mode would turn \r\n into \r\r\n
    p.write_bytes(('<?xml version="1.0"?>\n<items burpVersion="t">' + "".join(items) + "</items>\n").encode("utf-8"))
    return p


# --- parsing -------------------------------------------------------------------------------

def test_valid_export_decodes_base64_gzip_chunked_and_plain(fixtures_dir: Path, matcher: HostMatcher) -> None:
    res = import_burp_xml(fixtures_dir / "burp_valid.xml", matcher)
    assert (len(res.exchanges), res.skipped_out_of_scope, res.skipped_invalid) == (3, 1, 1)
    users, gql, profile = res.exchanges
    assert (users.method, users.host, users.path, users.query_keys) == ("GET", "api.target.com", "/api/users/1", ("expand",))
    assert users.status_code == 200 and users.response_mime.startswith("application/json")
    assert '"burp.alice@example.test"' in (users.response_body or "")  # gzip decoded (raw, pre-redaction)
    assert ("Authorization", f"Bearer {JWT}") in users.request_headers
    assert gql.response_body == '{"data":{"billing":{"amount":10,"plan":"pro"}}}'  # de-chunked, HTTP/2
    assert gql.request_body is not None and "GetBilling" in gql.request_body
    assert gql.request_mime == "application/json"
    assert (profile.method, profile.status_code) == ("PATCH", 403)  # base64="false" item
    assert profile.request_body == '{"displayName":"Alice","password":"burp-hunter2"}'


def test_request_body_is_excluded_from_model_dump(fixtures_dir: Path, matcher: HostMatcher) -> None:
    ex = import_burp_xml(fixtures_dir / "burp_valid.xml", matcher).exchanges[1]
    dumped = ex.model_dump()
    assert "request_body" not in dumped and "request_mime" not in dumped


def test_scope_filter_applies_to_burp(tmp_path: Path, matcher: HostMatcher) -> None:
    ok = _item("https://api.target.com/a", b"GET /a HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n{}")
    evil = _item("https://target.com.evil.com/a", b"GET /a HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n{}")
    res = import_burp_xml(_xml(tmp_path, ok, evil), matcher)
    assert [e.host for e in res.exchanges] == ["api.target.com"] and res.skipped_out_of_scope == 1


def test_items_without_response_or_bad_status_are_invalid(tmp_path: Path, matcher: HostMatcher) -> None:
    no_resp = _item("https://api.target.com/a", b"GET /a HTTP/1.1\r\n\r\n", None)
    bad_status = _item("https://api.target.com/b", b"GET /b HTTP/1.1\r\n\r\n", b"HTTP/1.1 abc Huh\r\n\r\n")
    res = import_burp_xml(_xml(tmp_path, no_resp, bad_status), matcher)
    assert res.exchanges == () and res.skipped_invalid == 2


def test_url_rebuilt_from_parts_and_method_from_request_line(tmp_path: Path, matcher: HostMatcher) -> None:
    req = base64.b64encode(b"DELETE /x HTTP/1.1\r\nHost: api.target.com\r\n\r\n").decode()
    resp = base64.b64encode(b"HTTP/1.1 204 No Content\r\n\r\n").decode()
    item = (f"<item><host>api.target.com</host><port>8443</port><protocol>https</protocol><path>/x</path>"
            f'<request base64="true">{req}</request><response base64="true">{resp}</response></item>')
    (ex,) = import_burp_xml(_xml(tmp_path, item), matcher).exchanges
    assert (ex.url, ex.method, ex.status_code, ex.response_body) == ("https://api.target.com:8443/x", "DELETE", 204, None)


def test_deflate_and_unknown_encoding(tmp_path: Path, matcher: HostMatcher) -> None:
    import zlib
    body = zlib.compress(b'{"a":1}')
    ok = _item("https://api.target.com/d", b"GET /d HTTP/1.1\r\n\r\n",
               b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\n\r\n" + body)
    br = _item("https://api.target.com/b", b"GET /b HTTP/1.1\r\n\r\n",
               b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n\r\n\x0b\x02\x80")
    d, b = import_burp_xml(_xml(tmp_path, ok, br), matcher).exchanges
    assert d.response_body == '{"a":1}' and b.response_body is None


def test_not_burp_root_rejected(tmp_path: Path, matcher: HostMatcher) -> None:
    p = tmp_path / "x.xml"
    p.write_text("<log/>")
    with pytest.raises(BurpImportError, match="not a Burp Suite XML export"):
        import_burp_xml(p, matcher)
    p.write_text("<items><item>")
    with pytest.raises(BurpImportError, match="cannot read Burp XML"):
        import_burp_xml(p, matcher)


# --- XML safety (XXE / entity expansion) ----------------------------------------------------

@pytest.mark.parametrize("name, reason", [
    ("burp_xxe.xml", "ENTITY"),
    ("burp_billion_laughs.xml", "ENTITY"),
    ("burp_external_dtd.xml", "external DTD"),
    ("burp_parameter_entity.xml", "parameter-entity"),
])
def test_dangerous_dtds_rejected(fixtures_dir: Path, matcher: HostMatcher, name: str, reason: str) -> None:
    with pytest.raises(BurpImportError, match=reason):
        import_burp_xml(fixtures_dir / name, matcher)


def test_burp_internal_dtd_accepted_and_stripped() -> None:
    text = '<?xml version="1.0"?>\n<!-- c -->\n<!DOCTYPE items [\n<!ELEMENT items (item*)>\n' \
           '<!ATTLIST items burpVersion CDATA "">\n<!-- ok -->\n]>\n<items/>'
    assert strip_prolog(text).strip() == "<items/>"


@pytest.mark.parametrize("decl", [
    '<!DOCTYPE items [<!entity x "y">]>',
    '<!DOCTYPE items PUBLIC "-//x//EN" "http://x.invalid/x.dtd">',
    "<!DOCTYPE items [<!NOTATION n SYSTEM 'x'>]>",
    "<!DOCTYPE items [<?pi data?>]>",
])
def test_check_doctype_rejects(decl: str) -> None:
    with pytest.raises(BurpImportError):
        check_doctype(decl)


def test_entity_reference_without_declaration_fails_closed(tmp_path: Path, matcher: HostMatcher) -> None:
    p = tmp_path / "x.xml"
    p.write_text("<items><item><url>&xxe;</url></item></items>")
    with pytest.raises(BurpImportError):
        import_burp_xml(p, matcher)


def test_entity_text_inside_payload_is_data_not_dtd(tmp_path: Path, matcher: HostMatcher) -> None:
    """A captured XXE test payload inside CDATA must not be treated as a DTD."""
    body = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>'
    item = _item("https://api.target.com/xml", b"POST /xml HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n" + body,
                 b"HTTP/1.1 200 OK\r\n\r\nok", b64=False, method="POST")
    (ex,) = import_burp_xml(_xml(tmp_path, item), matcher).exchanges
    assert ex.request_body is not None and "<!ENTITY x" in ex.request_body and ex.response_body == "ok"


# --- detection ------------------------------------------------------------------------------

PLAIN_ITEM = (
    "<item><url>https://api.target.com/p</url><method>POST</method>"
    '<request base64="false"><![CDATA[POST /p HTTP/1.1{nl}Content-Type: application/json{nl}{nl}{{"a":1}}]]></request>'
    '<response base64="false"><![CDATA[HTTP/1.1 200 OK{nl}Content-Type: application/json{nl}{nl}{{"ok":true}}]]></response>'
    "</item>"
)


@pytest.mark.parametrize("nl", ["\r\n", "\n", "\r\r\n"], ids=["crlf", "lf", "double-cr"])
def test_plain_payload_line_endings(tmp_path: Path, matcher: HostMatcher, nl: str) -> None:
    """CRLF, LF and Windows double-translated CRLF files all split headers/body the same way."""
    doc = f'<?xml version="1.0"?>{nl}<items>{nl}{PLAIN_ITEM.format(nl=nl)}{nl}</items>{nl}'
    p = tmp_path / "plain.xml"
    p.write_bytes(doc.encode("utf-8"))
    (ex,) = import_burp_xml(p, matcher).exchanges
    assert ex.request_body == '{"a":1}' and ex.request_mime == "application/json"
    assert ex.response_body == '{"ok":true}' and ex.response_mime == "application/json"
    assert ex.request_headers == (("Content-Type", "application/json"),)


def test_detect_format(tmp_path: Path, fixtures_dir: Path) -> None:
    assert detect_format(fixtures_dir / "har_valid.har") == "har"
    assert detect_format(fixtures_dir / "burp_valid.xml") == "burp-xml"
    (tmp_path / "cap1").write_bytes(b"\xef\xbb\xbf  {\"log\": {}}")
    (tmp_path / "cap2").write_text("\n<?xml version='1.0'?><items/>")
    (tmp_path / "cap3").write_text("hello")
    assert detect_format(tmp_path / "cap1") == "har"
    assert detect_format(tmp_path / "cap2") == "burp-xml"
    with pytest.raises(CaptureImportError, match="--format"):
        detect_format(tmp_path / "cap3")


def test_import_capture_dispatch_and_explicit_format(tmp_path: Path, fixtures_dir: Path, matcher: HostMatcher) -> None:
    assert len(import_capture(fixtures_dir / "burp_valid.xml", matcher).exchanges) == 3
    copy = tmp_path / "export.dat"
    shutil.copy(fixtures_dir / "burp_valid.xml", copy)
    assert len(import_capture(copy, matcher, "burp-xml").exchanges) == 3
    with pytest.raises(CaptureImportError):
        import_capture(copy, matcher, "har")
    with pytest.raises(CaptureImportError, match="unknown format"):
        import_capture(copy, matcher, "pcap")


def test_utf16_export(tmp_path: Path, matcher: HostMatcher) -> None:
    item = _item("https://api.target.com/a", b"GET /a HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n{}")
    p = tmp_path / "u16.xml"
    p.write_bytes(('<?xml version="1.0" encoding="UTF-16"?><items>' + item + "</items>").encode("utf-16"))
    assert len(import_burp_xml(p, matcher).exchanges) == 1


# --- CLI + end-to-end redaction -------------------------------------------------------------

@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    shutil.copy(ROOT / "config.yaml", tmp_path / "config.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    assert runner.invoke(app, ["init", "demo"]).exit_code == EXIT_OK
    return tmp_path


def test_cli_imports_burp_and_redacts_before_sqlite(ws: Path, fixtures_dir: Path) -> None:
    r = runner.invoke(app, ["import", str(fixtures_dir / "burp_valid.xml"), "-p", "demo", "-l", "A"])
    assert r.exit_code == EXIT_OK, r.output
    assert "imported 3 exchanges" in r.output and "skipped 1 out of scope, 1 invalid" in r.output
    inv = runner.invoke(app, ["inventory", "-p", "demo"]).output
    assert "POST    api.target.com/graphql::GetBilling" in inv and "3 endpoints" in inv
    conn = sqlite3.connect(ws / ".trafficdiff" / "trafficdiff.db")
    dump = "\n".join(conn.iterdump())
    conn.close()
    for secret in BURP_SECRETS:
        assert secret not in dump, secret
    assert "evil.com" not in dump and "[COOKIE]" in dump and "[EMAIL]" in dump and "[REDACTED]" in dump
    assert "displayName" in dump  # request key path stored; its value never is
    assert "Alice" not in dump


def test_cli_format_option_and_legacy_subcommand_word(ws: Path, fixtures_dir: Path) -> None:
    copy = ws / "burp-export.txt"
    shutil.copy(fixtures_dir / "burp_valid.xml", copy)
    assert runner.invoke(app, ["import", str(copy), "-p", "demo", "-l", "A", "--format", "burp-xml"]).exit_code == EXIT_OK
    assert runner.invoke(app, ["import", "burp", str(copy), "-p", "demo", "-l", "B"]).exit_code == EXIT_OK
    assert runner.invoke(app, ["import", "har", str(fixtures_dir / "har_valid.har"), "-p", "demo", "-l", "C"]).exit_code == EXIT_OK
    assert runner.invoke(app, ["import", str(copy), "-p", "demo", "-l", "A", "-f", "pcap"]).exit_code == EXIT_USAGE


def test_cli_multiple_files_and_xxe_exit_1(ws: Path, fixtures_dir: Path) -> None:
    r = runner.invoke(app, ["import", str(fixtures_dir / "har_valid.har"), str(fixtures_dir / "burp_valid.xml"),
                            "-p", "demo", "-l", "A"])
    assert r.exit_code == EXIT_OK and r.output.count("imported ") == 2
    r = runner.invoke(app, ["import", str(fixtures_dir / "burp_xxe.xml"), "-p", "demo", "-l", "A"])
    assert r.exit_code == EXIT_ERROR and "ENTITY" in r.output


def test_gzip_bomb_capped(tmp_path: Path, matcher: HostMatcher, monkeypatch: pytest.MonkeyPatch) -> None:
    import trafficdiff.importer as imp
    monkeypatch.setattr(imp, "MAX_DECODED_BODY", 1000)
    bomb = gzip.compress(b"{" + b" " * 100_000 + b"}")
    item = _item("https://api.target.com/z", b"GET /z HTTP/1.1\r\n\r\n",
                 b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n" + bomb)
    (ex,) = import_burp_xml(_xml(tmp_path, item), matcher).exchanges
    assert ex.response_body is None
