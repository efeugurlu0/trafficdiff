"""v0.4 safety regressions: zero-network guard, fail-closed persistence, exception hygiene."""

from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest

from trafficdiff.config import load_config
from trafficdiff.importer import CapturedExchange
from trafficdiff.redactor import RedactionError, Redactor
from trafficdiff.replay import persist
from trafficdiff.replay.hostguard import Target
from trafficdiff.replay.runner import PlannedRequest, ReplayResult, RunReport
from trafficdiff.replay.scrub import OutboundRequest
from trafficdiff.replay.transport import TransportResponse
from trafficdiff.storage import Repository, connect

ROOT = Path(__file__).resolve().parent.parent
SECRET = "ZqPERSISTCanary42"


def _raw_connect() -> None:
    sock = socket.socket()
    try:
        sock.connect(("93.184.216.34", 443))
    finally:
        sock.close()


@pytest.mark.parametrize("call", [
    lambda: socket.getaddrinfo("example.com", 443),
    lambda: socket.create_connection(("93.184.216.34", 443)),
    lambda: _raw_connect(),
    lambda: socket.gethostbyname("example.com"),
])
def test_zero_network_guard_is_active(call) -> None:  # noqa: ANN001
    guard = sys.modules["conftest"]
    with pytest.raises(AssertionError, match="network access attempted"):
        call()
    guard.NETWORK_ATTEMPTS.pop()


def _result(body: bytes) -> ReplayResult:
    src = CapturedExchange(method="GET", url="https://api.target.com/api/u/1", host="api.target.com", path="/api/u/1",
                           query_keys=(), status_code=200, request_headers=(), response_headers=(),
                           response_mime="application/json", response_body='{"id":1}')
    req = OutboundRequest("GET", Target("https", "api.target.com", 443, "/api/u/1", ""), "",
                          (("Authorization", f"Bearer {SECRET}"),), None, frozenset({"authorization"}), frozenset(),
                          (f"Bearer {SECRET}",))
    planned = PlannedRequest(1, src, req, None, ())
    resp = TransportResponse(200, (("Content-Type", "application/json"),), body, len(body), False)
    return ReplayResult(planned, "sent", None, resp, req, 0)


def _persist(tmp_path: Path, res: ReplayResult, redactor: Redactor) -> tuple[dict, list]:
    conn = connect(tmp_path / "t.db")
    repo = Repository(conn)
    pid = repo.create_project("p", "c")
    run = repo.create_replay_run(pid, "active", "A", "B", {}, "t")
    persist.persist_run(repo, pid, run, RunReport([res], None, 1), redactor, repo.identifier_key(pid), "A", "B", [])
    (row,) = repo.list_replay_results(pid)
    caps = repo.list_captures(pid, include_replay=True)
    conn.close()
    return row, caps


def test_echoed_credentials_masked_before_storage(tmp_path: Path) -> None:
    red = Redactor(load_config(ROOT / "config.yaml").redaction)
    row, caps = _persist(tmp_path, _result(f'{{"echo": "{SECRET}"}}'.encode()), red)
    assert row["outcome"] == "sent" and len(caps) == 1
    assert SECRET not in (tmp_path / "t.db").read_bytes().decode("latin-1")


def test_redaction_failure_stores_outcome_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    red = Redactor(load_config(ROOT / "config.yaml").redaction)

    def fail(ex):  # noqa: ANN001, ANN202
        raise RedactionError("Phase A redaction failed")

    monkeypatch.setattr(red, "redact_exchange", fail)
    row, caps = _persist(tmp_path, _result(b'{"id": 1}'), red)
    assert row["outcome"] == "redaction_failed" and row["capture_id"] is None and caps == []
    assert row["status_code"] == 200  # metadata kept


def test_link_source_survives_unredactable_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    red = Redactor(load_config(ROOT / "config.yaml").redaction)
    monkeypatch.setattr(red, "redact_exchange", lambda ex: (_ for _ in ()).throw(RedactionError("x")))
    link = persist.link_source(_result(b"{}").planned.source, red, b"k" * 32)
    assert link.resource_hash is None and len(link.fingerprint) == 32


def test_fingerprint_is_deterministic_and_keyed() -> None:
    red = Redactor(load_config(ROOT / "config.yaml").redaction)
    src = _result(b"{}").planned.source
    a = persist.link_source(src, red, b"k" * 32)
    assert a == persist.link_source(src, red, b"k" * 32)
    assert a.fingerprint != persist.link_source(src, red, b"j" * 32).fingerprint
    assert "api" not in a.fingerprint and a.endpoint_identity == "/api/u/{id}"


def test_binary_response_not_stored_as_text() -> None:
    assert persist.decode_body(b"\x89PNG", "image/png") is None
    assert persist.decode_body("é".encode("latin-1"), "text/plain; charset=latin-1") == "é"
    assert persist.decode_body(b"x", "text/plain; charset=bogus") == "x"
