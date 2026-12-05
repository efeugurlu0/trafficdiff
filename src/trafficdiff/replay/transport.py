"""Replay transport: one pinned-IP HTTP(S) request at a time, standard library only.

Guarantees of `PinnedTransport.send`:

- The TCP connection goes to the pinned IP that `hostguard` validated (no DNS
  lookup happens here), and the connected peer address is checked against it
  before any byte is sent; a mismatch fails closed.
- TLS verification is always on (`CERT_REQUIRED` + `check_hostname`), with the
  original hostname as SNI and for certificate matching; the `Host` header is
  the original hostname too. A custom CA bundle can be given; verification
  cannot be disabled.
- No proxies: `http.client` never reads proxy environment variables, and no
  CONNECT tunnel is ever set up (the equivalent of `trust_env=False`).
- A total per-request deadline (`timeout`) bounds connect, TLS, send and read.
- The request body was size-checked by `scrub`; the response is read in chunks
  and counted, and reading stops as soon as `max_response_bytes` is exceeded
  (only status and headers are kept). `Accept-Encoding: identity` is sent;
  gzip/deflate answers are decoded with the same cap.
- No retries, no keep-alive, no redirects (the runner decides about redirects).
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from trafficdiff.replay.scrub import OutboundRequest

CHUNK = 16 * 1024


class TransportError(Exception):
    """Transport failure with a fixed code (never data from the exchange)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class Limits:
    timeout: float
    max_response_bytes: int


@dataclass(frozen=True, slots=True)
class TransportResponse:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes | None          # None when truncated or undecodable
    bytes_read: int
    truncated: bool


class Transport(Protocol):
    def send(self, req: OutboundRequest, pinned_ip: str, limits: Limits) -> TransportResponse: ...


def tls_context(ca_bundle: str | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca_bundle)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _same_ip(a: str, b: str) -> bool:
    try:
        return ipaddress.ip_address(a.split("%", 1)[0]) == ipaddress.ip_address(b)
    except ValueError:
        return False


class _Deadline:
    def __init__(self, seconds: float, clock: Callable[[], float]) -> None:
        self.clock = clock
        self.end = clock() + seconds

    def remaining(self) -> float:
        left = self.end - self.clock()
        if left <= 0:
            raise TransportError("timeout")
        return left


class _PinnedMixin:
    """Connect to the pinned IP; `self.host` stays the original hostname (Host header, SNI)."""

    pinned_ip: str
    deadline: _Deadline
    connect_fn: Callable[..., socket.socket]

    def _pinned_socket(self, port: int) -> socket.socket:
        sock = self.connect_fn((self.pinned_ip, port), self.deadline.remaining())
        try:
            peer = sock.getpeername()[0]
            if not _same_ip(str(peer), self.pinned_ip):
                raise TransportError("peer_address_mismatch")
            sock.settimeout(self.deadline.remaining())
        except BaseException:
            sock.close()
            raise
        return sock


class PinnedHTTPSConnection(_PinnedMixin, http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, pinned_ip: str, context: ssl.SSLContext,
                 deadline: _Deadline, connect_fn: Callable[..., socket.socket]) -> None:
        super().__init__(host, port, timeout=deadline.remaining(), context=context)
        self.pinned_ip, self.deadline, self.connect_fn, self.tls = pinned_ip, deadline, connect_fn, context

    def connect(self) -> None:
        sock = self._pinned_socket(self.port)
        try:
            self.sock = self.tls.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


class PinnedHTTPConnection(_PinnedMixin, http.client.HTTPConnection):
    def __init__(self, host: str, port: int, pinned_ip: str, deadline: _Deadline,
                 connect_fn: Callable[..., socket.socket]) -> None:
        super().__init__(host, port, timeout=deadline.remaining())
        self.pinned_ip, self.deadline, self.connect_fn = pinned_ip, deadline, connect_fn

    def connect(self) -> None:
        self.sock = self._pinned_socket(self.port)


def _decode(body: bytes, encoding: str, cap: int) -> tuple[bytes | None, bool]:
    """(decoded body or None, decoded size exceeded the cap)."""
    enc = encoding.strip().lower()
    if enc in ("", "identity"):
        return body, False
    if enc not in ("gzip", "x-gzip", "deflate"):
        return None, False
    wbits = 16 + zlib.MAX_WBITS if "gzip" in enc else zlib.MAX_WBITS
    try:
        d = zlib.decompressobj(wbits)
        out = d.decompress(body, cap + 1)
    except zlib.error:
        if enc == "deflate":
            try:
                d = zlib.decompressobj(-zlib.MAX_WBITS)
                out = d.decompress(body, cap + 1)
            except zlib.error:
                return None, False
        else:
            return None, False
    return (None, True) if len(out) > cap else (out, False)


class PinnedTransport:
    """The real transport. `connect_fn` / `context` are injectable for tests (no real sockets in tests)."""

    def __init__(self, ca_bundle: str | None = None, *, context: ssl.SSLContext | None = None,
                 connect_fn: Callable[..., socket.socket] | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.context = context or tls_context(ca_bundle)
        self.connect_fn = connect_fn or socket.create_connection
        self.clock = clock

    def _connection(self, req: OutboundRequest, pinned_ip: str, deadline: _Deadline) -> http.client.HTTPConnection:
        t = req.target
        if t.scheme == "https":
            return PinnedHTTPSConnection(t.host, t.port, pinned_ip, self.context, deadline, self.connect_fn)
        return PinnedHTTPConnection(t.host, t.port, pinned_ip, deadline, self.connect_fn)

    def send(self, req: OutboundRequest, pinned_ip: str, limits: Limits) -> TransportResponse:
        deadline = _Deadline(limits.timeout, self.clock)
        conn = self._connection(req, pinned_ip, deadline)
        try:
            return self._exchange(conn, req, deadline, limits)
        except TransportError:
            raise
        except ssl.SSLCertVerificationError:
            raise TransportError("tls_verification_failed") from None
        except ssl.SSLError:
            raise TransportError("tls_error") from None
        except (TimeoutError, socket.timeout):
            raise TransportError("timeout") from None
        except (ConnectionError, OSError):
            raise TransportError("connection_failed") from None
        except (http.client.HTTPException, ValueError):
            raise TransportError("protocol_error") from None
        finally:
            conn.close()

    def _exchange(self, conn: http.client.HTTPConnection, req: OutboundRequest, deadline: _Deadline,
                  limits: Limits) -> TransportResponse:
        conn.putrequest(req.method, req.request_target, skip_accept_encoding=True)
        for name, value in req.headers:
            conn.putheader(name, value)
        if req.body is not None:
            conn.putheader("Content-Length", str(len(req.body)))
        conn.putheader("Connection", "close")
        conn.endheaders(req.body)
        deadline.remaining()
        resp = conn.getresponse()
        headers = tuple((n, v) for n, v in resp.getheaders())
        chunks: list[bytes] = []
        total = 0
        truncated = False
        if req.method != "HEAD":
            while True:
                if conn.sock is not None:
                    conn.sock.settimeout(deadline.remaining())
                chunk = resp.read(min(CHUNK, limits.max_response_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > limits.max_response_bytes:
                    truncated = True
                    chunks.clear()  # metadata only
                    break
                chunks.append(chunk)
        if truncated:
            return TransportResponse(resp.status, headers, None, total, True)
        raw = b"".join(chunks)
        encoding = next((v for n, v in headers if n.lower() == "content-encoding"), "")
        body, too_big = _decode(raw, encoding, limits.max_response_bytes)
        return TransportResponse(resp.status, headers, body, total, too_big)
