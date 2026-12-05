"""v0.4 pinned transport: validated IP governs the socket, SNI/Host stay the hostname, limits hold.

No real socket is opened: the connect function, socket and TLS context are in-memory fakes.
"""

from __future__ import annotations

import gzip
import io
import ssl

import pytest

from trafficdiff.replay.hostguard import Target
from trafficdiff.replay.scrub import OutboundRequest
from trafficdiff.replay.transport import Limits, PinnedTransport, TransportError, tls_context


class CountingReader(io.BytesIO):
    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.max_pos = 0

    def _track(self, out: bytes) -> bytes:
        self.max_pos = max(self.max_pos, self.tell())
        return out

    def read(self, n: int | None = -1) -> bytes:  # type: ignore[override]
        return self._track(super().read(n))

    def read1(self, n: int = -1) -> bytes:  # type: ignore[override]
        return self._track(super().read1(n))

    def readinto(self, b) -> int:  # type: ignore[no-untyped-def, override]
        n = super().readinto(b)
        self._track(b"")
        return n

    def readline(self, n: int | None = -1) -> bytes:  # type: ignore[override]
        return self._track(super().readline(n))


class FakeSock:
    def __init__(self, peer: str, response: bytes) -> None:
        self.peer = peer
        self.sent = b""
        self.reader = CountingReader(response)
        self.timeouts: list[float | None] = []
        self.closed = False

    def getpeername(self) -> tuple[str, int]:
        return (self.peer, 443)

    def settimeout(self, t: float | None) -> None:
        self.timeouts.append(t)

    def sendall(self, data: bytes) -> None:
        self.sent += data

    def makefile(self, *a: object, **k: object) -> CountingReader:
        return self.reader

    def close(self) -> None:
        self.closed = True


class FakeTLS:
    def __init__(self, fail: Exception | None = None) -> None:
        self.server_hostnames: list[str] = []
        self.fail = fail

    def wrap_socket(self, sock: FakeSock, server_hostname: str) -> FakeSock:
        self.server_hostnames.append(server_hostname)
        if self.fail:
            raise self.fail
        return sock


def response(body: bytes = b'{"ok":true}', status: str = "200 OK", extra: str = "") -> bytes:
    return (f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n{extra}\r\n"
            .encode() + body)


def make_req(method: str = "GET", host: str = "api.target.com", port: int = 443, body: bytes | None = None,
             scheme: str = "https") -> OutboundRequest:
    return OutboundRequest(method=method, target=Target(scheme, host, port, "/api/users/1", "a=1"), query="a=1",
                           headers=(("Accept", "application/json"), ("Authorization", "Bearer B_TOK")), body=body,
                           injected_header_names=frozenset({"authorization"}), injected_query_keys=frozenset(),
                           injected_values=("Bearer B_TOK",))


def transport(sock: FakeSock, tls: FakeTLS | None = None):
    calls: list[tuple[tuple[str, int], float]] = []

    def connect_fn(addr: tuple[str, int], timeout: float) -> FakeSock:
        calls.append((addr, timeout))
        return sock

    return PinnedTransport(context=tls or FakeTLS(), connect_fn=connect_fn), calls  # type: ignore[arg-type]


LIMITS = Limits(timeout=5.0, max_response_bytes=1024)


def test_connects_to_pinned_ip_with_original_host_for_sni_and_host_header() -> None:
    sock, tls = FakeSock("93.184.216.34", response()), FakeTLS()
    t, calls = transport(sock, tls)
    resp = t.send(make_req(), "93.184.216.34", LIMITS)
    assert calls[0][0] == ("93.184.216.34", 443)          # socket goes to the validated IP
    assert tls.server_hostnames == ["api.target.com"]     # SNI + certificate hostname
    head = sock.sent.split(b"\r\n\r\n", 1)[0].decode()
    assert head.startswith("GET /api/users/1?a=1 HTTP/1.1")
    assert "Host: api.target.com" in head and "93.184.216.34" not in head
    assert "Connection: close" in head
    assert "Accept-Encoding: identity" not in head or head.count("Accept-Encoding") == 1
    assert resp.status == 200 and resp.body == b'{"ok":true}' and not resp.truncated
    assert sock.closed


def test_peer_mismatch_fails_closed_before_sending() -> None:
    sock = FakeSock("10.0.0.9", response())
    t, _ = transport(sock)
    with pytest.raises(TransportError, match="peer_address_mismatch"):
        t.send(make_req(), "93.184.216.34", LIMITS)
    assert sock.sent == b"" and sock.closed


def test_tls_verification_failure_maps_to_fixed_code() -> None:
    sock = FakeSock("93.184.216.34", response())
    t, _ = transport(sock, FakeTLS(ssl.SSLCertVerificationError("hostname mismatch")))
    with pytest.raises(TransportError, match="tls_verification_failed"):
        t.send(make_req(), "93.184.216.34", LIMITS)
    assert sock.sent == b""


def test_real_tls_context_always_verifies() -> None:
    ctx = tls_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_response_size_limit_stops_reading_early() -> None:
    big = b"x" * (5 * 1024 * 1024)
    sock = FakeSock("93.184.216.34", response(big))
    t, _ = transport(sock)
    resp = t.send(make_req(), "93.184.216.34", LIMITS)
    assert resp.truncated and resp.body is None and resp.status == 200
    assert resp.bytes_read <= LIMITS.max_response_bytes + 16 * 1024
    assert sock.reader.max_pos < 64 * 1024  # stopped long before the 5 MiB body was consumed


def test_gzip_bomb_capped() -> None:
    bomb = gzip.compress(b"0" * (2 * 1024 * 1024))
    sock = FakeSock("93.184.216.34", response(bomb, extra="Content-Encoding: gzip\r\n"))
    t, _ = transport(sock)
    resp = t.send(make_req(), "93.184.216.34", Limits(5.0, max(len(bomb) + 10, 4096)))
    assert resp.body is None and resp.truncated


def test_gzip_small_body_decoded() -> None:
    sock = FakeSock("93.184.216.34", response(gzip.compress(b'{"a":1}'), extra="Content-Encoding: gzip\r\n"))
    t, _ = transport(sock)
    assert t.send(make_req(), "93.184.216.34", LIMITS).body == b'{"a":1}'


def test_timeout_is_mandatory_and_deadline_applied() -> None:
    now = [0.0]
    sock = FakeSock("93.184.216.34", response())

    def connect_fn(addr: tuple[str, int], timeout: float) -> FakeSock:
        now[0] += 10.0  # connect "took" longer than the deadline
        return sock

    t = PinnedTransport(context=FakeTLS(), connect_fn=connect_fn, clock=lambda: now[0])  # type: ignore[arg-type]
    with pytest.raises(TransportError, match="timeout"):
        t.send(make_req(), "93.184.216.34", Limits(timeout=5.0, max_response_bytes=1024))


def test_connection_errors_map_to_fixed_codes() -> None:
    def refused(addr: tuple[str, int], timeout: float) -> FakeSock:
        raise ConnectionRefusedError("refused 93.184.216.34 secret-ish detail")

    t = PinnedTransport(context=FakeTLS(), connect_fn=refused)  # type: ignore[arg-type]
    with pytest.raises(TransportError) as exc:
        t.send(make_req(), "93.184.216.34", LIMITS)
    assert exc.value.code == "connection_failed" and "detail" not in str(exc.value)


def test_body_sent_with_content_length() -> None:
    sock = FakeSock("93.184.216.34", response())
    t, _ = transport(sock)
    t.send(make_req("POST", body=b'{"x":1}'), "93.184.216.34", LIMITS)
    head, body = sock.sent.split(b"\r\n\r\n", 1)
    assert b"Content-Length: 7" in head and body == b'{"x":1}'


def test_plain_http_uses_pinned_ip_without_tls() -> None:
    sock, tls = FakeSock("93.184.216.34", response()), FakeTLS()
    t, calls = transport(sock, tls)
    t.send(make_req(scheme="http", port=80), "93.184.216.34", LIMITS)
    assert calls[0][0] == ("93.184.216.34", 80) and tls.server_hostnames == []


def test_ipv6_pinned_address() -> None:
    sock = FakeSock("2606:4700::1", response())
    t, calls = transport(sock)
    t.send(make_req(), "2606:4700::1", LIMITS)
    assert calls[0][0] == ("2606:4700::1", 443)


def test_default_transport_uses_guarded_socket_layer() -> None:
    """Without injected fakes the transport goes through socket.create_connection, which tests block."""
    import sys

    guard = sys.modules["conftest"]
    t = PinnedTransport(context=FakeTLS())  # type: ignore[arg-type]
    with pytest.raises(AssertionError, match="network access attempted"):
        t.send(make_req(), "93.184.216.34", LIMITS)
    assert guard.NETWORK_ATTEMPTS[-1] == "socket.create_connection"
    guard.NETWORK_ATTEMPTS.pop()  # expected attempt (blocked); keep the per-test zero-network check green
