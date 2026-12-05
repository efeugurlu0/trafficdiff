"""Replay runner: plan (always) and execute (only with `--allow-active`).

- `plan()` never resolves DNS and never opens a socket: it only scrubs and
  checks each source request and produces a masked eligibility report.
- `Runner.run()` executes the planned, permitted requests in order with
  `concurrency` workers (default 1), a shared rate limiter (default 1 req/s),
  a hard `max_requests` cap (redirect hops count), no retries, and safe stops:
  HTTP 429, 503 with Retry-After, three transport errors in a row, a rejected
  destination or a failed redirect check stop the whole run. Requests not yet
  started are reported as `not_sent_run_stopped`.
- Redirects are not followed unless `follow_redirects > 0`; then every hop is
  re-validated (host allowlist, port, scheme, DNS + IP policy, method gate) before
  it is sent, and a cross-origin hop drops the injected credentials.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from urllib.parse import urljoin

from trafficdiff.importer import CapturedExchange
from trafficdiff.replay.hostguard import DestinationRejected, Resolver, parse_target, resolve_destination
from trafficdiff.replay.scrub import (
    MUTATION_METHODS,
    SAFE_METHODS,
    OutboundRequest,
    Refused,
    RoleCredentials,
    ScrubPolicy,
    build_outbound,
    describe,
    pre_send_gate,
)
from trafficdiff.replay.transport import Limits, Transport, TransportError, TransportResponse

MAX_CONSECUTIVE_ERRORS = 3
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


@dataclass(frozen=True, slots=True)
class ReplaySettings:
    active: bool = False
    allow_mutations: bool = False
    max_requests: int = 25
    rate: float = 1.0
    concurrency: int = 1
    timeout: float = 10.0
    max_response_bytes: int = 1024 * 1024
    max_request_bytes: int = 64 * 1024
    follow_redirects: int = 0

    def public(self) -> dict[str, object]:
        """Non-secret settings recorded with a run."""
        return {
            "allow_mutations": self.allow_mutations, "max_requests": self.max_requests, "rate": self.rate,
            "concurrency": self.concurrency, "timeout": self.timeout,
            "max_response_bytes": self.max_response_bytes, "max_request_bytes": self.max_request_bytes,
            "follow_redirects": self.follow_redirects,
        }


@dataclass(slots=True)
class PlannedRequest:
    seq: int
    source: CapturedExchange
    outbound: OutboundRequest | None
    refusal: str | None
    secrets: tuple[str, ...] = ()

    @property
    def eligible(self) -> bool:
        return self.outbound is not None

    def describe(self) -> dict[str, object]:
        if self.outbound is not None:
            return {"seq": self.seq, "decision": "eligible", **describe(self.outbound)}
        from trafficdiff.identity import template_path

        return {"seq": self.seq, "decision": "refused", "reason": self.refusal,
                "method": self.source.method.upper(), "host": self.source.host,
                "path": template_path(self.source.path)}


@dataclass(slots=True)
class ReplayResult:
    planned: PlannedRequest
    outcome: str                     # sent | refused | transport_error | not_sent_* | destination_rejected
    reason: str | None = None
    response: TransportResponse | None = None
    final_request: OutboundRequest | None = None
    redirect_hops: int = 0


@dataclass(slots=True)
class RunReport:
    results: list[ReplayResult] = field(default_factory=list)
    stop_reason: str | None = None
    sent: int = 0


def plan(sources: Sequence[CapturedExchange], policy: ScrubPolicy, creds: RoleCredentials,
         max_requests: int) -> list[PlannedRequest]:
    """Masked eligibility for every source request; no DNS, no network. Over the cap = refused."""
    from trafficdiff.replay.scrub import source_secrets

    out: list[PlannedRequest] = []
    eligible = 0
    for i, ex in enumerate(sources, 1):
        try:
            req = build_outbound(ex, policy, creds)
        except Refused as exc:
            out.append(PlannedRequest(i, ex, None, exc.code))
            continue
        if eligible >= max_requests:
            out.append(PlannedRequest(i, ex, None, "over_max_requests"))
            continue
        eligible += 1
        try:
            secrets = tuple(source_secrets(ex, policy))
        except Exception:  # noqa: BLE001 - fail closed
            out.append(PlannedRequest(i, ex, None, "scrub_failed"))
            continue
        out.append(PlannedRequest(i, ex, req, None, secrets))
    return out


class RateLimiter:
    def __init__(self, rate: float, clock: Callable[[], float], sleep: Callable[[float], None]) -> None:
        self.interval = 1.0 / rate
        self.clock, self.sleep = clock, sleep
        self.next_at: float | None = None
        self.lock = threading.Lock()

    def wait(self) -> None:
        with self.lock:
            now = self.clock()
            if self.next_at is not None and now < self.next_at:
                self.sleep(self.next_at - now)
                now = self.next_at
            self.next_at = now + self.interval


class _Stop(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Runner:
    def __init__(self, settings: ReplaySettings, policy: ScrubPolicy, transport: Transport, resolver: Resolver,
                 lab_networks: Sequence[str] = (), clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        if not settings.active:
            raise ValueError("Runner requires active mode")
        self.settings, self.policy, self.transport, self.resolver = settings, policy, transport, resolver
        self.lab = tuple(lab_networks)
        self.limiter = RateLimiter(settings.rate, clock, sleep)
        self.limits = Limits(settings.timeout, settings.max_response_bytes)
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.stop_reason: str | None = None
        self.sent = 0
        self.consecutive_errors = 0

    # -- public ---------------------------------------------------------------------------------
    def run(self, planned: Sequence[PlannedRequest]) -> RunReport:
        results: dict[int, ReplayResult] = {}
        todo = [p for p in planned if p.eligible]
        for p in planned:
            if not p.eligible:
                results[p.seq] = ReplayResult(p, "refused", p.refusal)
        if self.settings.concurrency <= 1:
            for p in todo:
                results[p.seq] = self._one(p)
        else:
            with ThreadPoolExecutor(max_workers=self.settings.concurrency) as pool:
                for p, res in zip(todo, pool.map(self._one, todo), strict=True):
                    results[p.seq] = res
        return RunReport([results[p.seq] for p in planned], self.stop_reason, self.sent)

    # -- internals ------------------------------------------------------------------------------
    def _halt(self, reason: str) -> None:
        with self.lock:
            if self.stop_reason is None:
                self.stop_reason = reason
            self.stop_event.set()

    def _reserve(self) -> bool:
        with self.lock:
            if self.stop_event.is_set() or self.sent >= self.settings.max_requests:
                return False
            self.sent += 1
            return True

    def _one(self, p: PlannedRequest) -> ReplayResult:
        if self.stop_event.is_set():
            return ReplayResult(p, "not_sent_run_stopped", self.stop_reason)
        assert p.outbound is not None
        req = p.outbound
        hops = 0
        origin = req.target.origin
        while True:
            try:
                pre_send_gate(req, p.secrets)
                pinned = resolve_destination(req.target, self.resolver, self.lab)
            except Refused as exc:
                return ReplayResult(p, "refused", exc.code, redirect_hops=hops)
            except DestinationRejected as exc:
                self._halt("destination_rejected")
                return ReplayResult(p, "destination_rejected", exc.code, redirect_hops=hops)
            if self.stop_event.is_set():
                return ReplayResult(p, "not_sent_run_stopped", self.stop_reason, redirect_hops=hops)
            if not self._reserve():
                reason = self.stop_reason if self.stop_event.is_set() else "max_requests_reached"
                outcome = "not_sent_run_stopped" if self.stop_event.is_set() else "not_sent_max_requests"
                return ReplayResult(p, outcome, reason, redirect_hops=hops)
            self.limiter.wait()
            try:
                resp = self.transport.send(req, pinned, self.limits)
            except TransportError as exc:
                with self.lock:
                    self.consecutive_errors += 1
                    errors = self.consecutive_errors
                if errors >= MAX_CONSECUTIVE_ERRORS:
                    self._halt("repeated_transport_errors")
                return ReplayResult(p, "transport_error", exc.code, final_request=req, redirect_hops=hops)
            except Exception:  # noqa: BLE001 - unknown transport failure: stop the run safely
                self._halt("transport_failure")
                return ReplayResult(p, "transport_error", "transport_failure", final_request=req, redirect_hops=hops)
            with self.lock:
                self.consecutive_errors = 0
            if resp.status == 429:
                self._halt("target_rate_limited")
            elif resp.status == 503 and any(n.lower() == "retry-after" for n, _ in resp.headers):
                self._halt("target_unavailable")
            location = next((v for n, v in resp.headers if n.lower() == "location"), None)
            if (resp.status in REDIRECT_STATUSES and location and hops < self.settings.follow_redirects
                    and not self.stop_event.is_set()):
                try:
                    req = self._redirect(req, resp.status, location, origin)
                except _Stop as stop:
                    self._halt(stop.reason)
                    return ReplayResult(p, "sent", None, resp, req, hops)
                hops += 1
                continue
            return ReplayResult(p, "sent", None, resp, req, hops)

    def _redirect(self, req: OutboundRequest, status: int, location: str,
                  origin: tuple[str, str, int]) -> OutboundRequest:
        rc = self.policy.replay
        try:
            target = parse_target(urljoin(req.target.url(req.query), location.strip()),
                                  rc.allowed_hosts, rc.allowed_ports, rc.allow_http)
        except DestinationRejected:
            raise _Stop("redirect_validation_failed") from None
        method, body = req.method, req.body
        headers = req.headers
        if status == 303 or (status in (301, 302) and method != "GET"):
            method, body = "GET", None
            headers = tuple((n, v) for n, v in headers if n.lower() != "content-type")
        if method in MUTATION_METHODS and not self.settings.allow_mutations:
            raise _Stop("redirect_validation_failed")
        if method not in SAFE_METHODS | MUTATION_METHODS:
            raise _Stop("redirect_validation_failed")
        injected_values = req.injected_values
        injected_headers = req.injected_header_names
        if target.origin != origin:
            if body is not None and req.injected_values:
                raise _Stop("cross_origin_redirect_with_credentials")
            headers = tuple((n, v) for n, v in headers if n.lower() not in req.injected_header_names)
            injected_values, injected_headers = (), frozenset()
        new = replace(req, method=method, target=target, query=target.query, headers=headers, body=body,
                      injected_header_names=injected_headers, injected_query_keys=frozenset(),
                      injected_values=injected_values)
        if target.origin != origin and any(v and v in target.query for v in req.injected_values):
            raise _Stop("cross_origin_redirect_with_credentials")
        return new
