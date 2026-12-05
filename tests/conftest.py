import socket
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


class NetworkBlocked(AssertionError):
    """Raised when any test tries to resolve a name or open a network connection."""


NETWORK_ATTEMPTS: list[str] = []


def _blocked(name: str):
    def guard(*args, **kwargs):  # noqa: ANN002, ANN003
        NETWORK_ATTEMPTS.append(name)
        raise NetworkBlocked(f"network access attempted in tests: {name}")
    return guard


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch):
    """Zero external network traffic: every DNS lookup and socket connect in any test raises.

    Replay tests use in-memory fakes (resolver, connect function, TLS context, transport);
    this guard proves nothing slipped past them.
    """
    for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "create_connection"):
        monkeypatch.setattr(socket, name, _blocked(f"socket.{name}"))
    monkeypatch.setattr(socket.socket, "connect", _blocked("socket.connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked("socket.connect_ex"))
    before = len(NETWORK_ATTEMPTS)
    yield
    assert len(NETWORK_ATTEMPTS) == before, f"network access attempted: {NETWORK_ATTEMPTS[before:]}"
