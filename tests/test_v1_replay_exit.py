"""v1.0 replay exit-code semantics (CLI integration, in-memory transport, zero sockets).

0 completed / --max-requests / dry-run; 3 scope or fail-closed safety stop; 4 unexpected
or repeated transport failure; 5 target pushback (429, 503 + Retry-After).
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from trafficdiff import cli
from trafficdiff.cli import (
    EXIT_OK,
    EXIT_REPLAY_PUSHBACK,
    EXIT_REPLAY_SAFETY,
    EXIT_REPLAY_TRANSPORT,
    app,
    replay_exit_code,
)
from trafficdiff.replay.runner import RunReport
from v1_scenario import SETUP, FakeTransport, build_workspace, har_entry, install_fake_replay

runner = CliRunner()
BASE = ("replay", "gets.har", "-p", "demo", "--source-role", "A", "--as-role", "B", "--allow-active")


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    build_workspace(tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    for args in SETUP:
        assert runner.invoke(app, list(args)).exit_code == EXIT_OK
    entries = [har_entry("GET", f"https://api.target.com/api/things/{i}", {"id": i}) for i in range(1, 6)]
    (tmp_path / "gets.har").write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
    yield tmp_path


def _replay(monkeypatch: pytest.MonkeyPatch, mode: str = "ok", ip: str = "93.184.216.34", *extra: str) -> Any:
    fake = FakeTransport(mode)
    install_fake_replay(monkeypatch, fake, ip)
    return runner.invoke(app, [*BASE, *extra]), fake


def test_normal_completion_exits_0(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    r, fake = _replay(monkeypatch)
    assert r.exit_code == EXIT_OK, r.output
    assert len(fake.sent) == 5 and "stopped" not in r.output


def test_max_requests_exits_0(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    r, fake = _replay(monkeypatch, "ok", "93.184.216.34", "--max-requests", "2")
    assert r.exit_code == EXIT_OK, r.output
    assert len(fake.sent) == 2


def test_dry_run_exits_0(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeTransport()
    install_fake_replay(monkeypatch, fake)
    r = runner.invoke(app, [*BASE[:-1]])
    assert r.exit_code == EXIT_OK and fake.sent == []


def test_planned_refusals_alone_exit_0(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A capture with a mutation (refused at plan time, no --allow-mutations) is not a stop."""
    entries = [har_entry("GET", "https://api.target.com/api/a/1", {"id": 1}),
               har_entry("DELETE", "https://api.target.com/api/a/1", {"ok": 1})]
    Path("mixed.har").write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
    fake = FakeTransport()
    install_fake_replay(monkeypatch, fake)
    r = runner.invoke(app, ["replay", "mixed.har", *BASE[2:]])
    assert r.exit_code == EXIT_OK, r.output
    assert "1 refused" in r.output


def test_scope_violation_private_ip_exits_3(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    r, fake = _replay(monkeypatch, "ok", "10.0.0.7")  # DNS answer outside the permitted space
    assert r.exit_code == EXIT_REPLAY_SAFETY, r.output
    assert fake.sent == [] and "stopped: destination_rejected" in r.output


def test_redirect_out_of_scope_exits_3(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    r, _ = _replay(monkeypatch, "redirect", "93.184.216.34", "--follow-redirects", "2")
    assert r.exit_code == EXIT_REPLAY_SAFETY, r.output
    assert "redirect_validation_failed" in r.output


def test_unexpected_transport_failure_exits_4(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    r, fake = _replay(monkeypatch, "boom")
    assert r.exit_code == EXIT_REPLAY_TRANSPORT, r.output
    assert len(fake.sent) == 1 and "transport_failure" in r.output


def test_repeated_transport_errors_exit_4(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    r, _ = _replay(monkeypatch, "timeout")
    assert r.exit_code == EXIT_REPLAY_TRANSPORT, r.output
    assert "repeated_transport_errors" in r.output


@pytest.mark.parametrize("mode,reason", [("429", "target_rate_limited"), ("503", "target_unavailable")])
def test_target_pushback_exits_5(ws: Path, monkeypatch: pytest.MonkeyPatch, mode: str, reason: str) -> None:
    r, fake = _replay(monkeypatch, mode)
    assert r.exit_code == EXIT_REPLAY_PUSHBACK, r.output
    assert len(fake.sent) == 1 and reason in r.output


def test_runtime_presend_refusal_exits_3(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from trafficdiff.replay import runner as runner_mod
    from trafficdiff.replay.scrub import Refused

    def gate(req: Any, secrets: Any) -> None:
        raise Refused("secret_in_outbound_request")

    monkeypatch.setattr(runner_mod, "pre_send_gate", gate)
    r, fake = _replay(monkeypatch)
    assert r.exit_code == EXIT_REPLAY_SAFETY, r.output
    assert fake.sent == []


def test_exit_code_precedence() -> None:
    class P:
        eligible = True

    class R:
        def __init__(self, outcome: str) -> None:
            self.outcome, self.planned = outcome, P()

    assert replay_exit_code(RunReport([], None, 0)) == EXIT_OK
    assert replay_exit_code(RunReport([], "max_requests_reached", 3)) == EXIT_OK
    assert replay_exit_code(RunReport([R("sent")], "target_rate_limited", 1)) == EXIT_REPLAY_PUSHBACK
    assert replay_exit_code(RunReport([R("refused")], "target_rate_limited", 1)) == EXIT_REPLAY_SAFETY
    assert replay_exit_code(RunReport([R("destination_rejected")], "transport_failure", 1)) == EXIT_REPLAY_SAFETY
    assert replay_exit_code(RunReport([R("transport_error")], "repeated_transport_errors", 1)) == EXIT_REPLAY_TRANSPORT
    assert cli.EXIT_USAGE == 2 and cli.EXIT_ERROR == 1
