"""v0.4 runner: dry-run purity, caps, rate limit, no retries, stop conditions, redirect re-validation."""

from __future__ import annotations

import threading

import pytest

from trafficdiff.config import AppConfig, ReplayConfig, load_config
from trafficdiff.importer import CapturedExchange
from trafficdiff.redactor import Redactor
from trafficdiff.replay.runner import Runner, ReplaySettings, plan
from trafficdiff.replay.scrub import OutboundRequest, RoleCredentials, ScrubPolicy
from trafficdiff.replay.transport import Limits, TransportError, TransportResponse

PUBLIC = "93.184.216.34"


@pytest.fixture
def cfg(fixtures_dir) -> AppConfig:  # noqa: ANN001
    base = load_config(fixtures_dir.parent.parent / "config.yaml")
    return base.model_copy(update={"replay": ReplayConfig(allowed_hosts=["api.target.com", "other.target.com"])})


def ex(path: str = "/api/a", method: str = "GET", host: str = "api.target.com") -> CapturedExchange:
    return CapturedExchange(method=method, url=f"https://{host}{path}", host=host, path=path, query_keys=(),
                            status_code=200, request_headers=(("Cookie", "sid=SOURCE_COOKIE_CANARY"),),
                            response_headers=(), response_mime="application/json", response_body='{"a":1}')


class FakeTransport:
    def __init__(self, responses: dict[str, object] | None = None, default: object = None) -> None:
        self.responses = responses or {}
        self.default = default or TransportResponse(200, (("Content-Type", "application/json"),), b'{"a":1}', 7, False)
        self.sent: list[tuple[OutboundRequest, str]] = []
        self.lock = threading.Lock()

    def send(self, req: OutboundRequest, pinned_ip: str, limits: Limits) -> TransportResponse:
        with self.lock:
            self.sent.append((req, pinned_ip))
        r = self.responses.get(req.target.host + req.target.path, self.default)
        if isinstance(r, Exception):
            raise r
        return r  # type: ignore[return-value]


def resolver_for(answers: dict[str, list[str]] | None = None):
    calls: list[str] = []

    def resolve(host: str, port: int) -> list[str]:
        calls.append(host)
        return (answers or {}).get(host, [PUBLIC])

    return resolve, calls


class Clock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, s: float) -> None:
        self.sleeps.append(s)
        self.now += s


def setup(cfg: AppConfig, sources: list[CapturedExchange], transport: FakeTransport, answers=None, lab=(),
          creds: RoleCredentials | None = None, **settings: object):
    s = ReplaySettings(active=True, **settings)  # type: ignore[arg-type]
    pol = ScrubPolicy(cfg.replay, Redactor(cfg.redaction), s.allow_mutations, s.max_request_bytes)
    planned = plan(sources, pol, creds or RoleCredentials("unauth"), s.max_requests)
    resolve, calls = resolver_for(answers)
    clock = Clock()
    runner = Runner(s, pol, transport, resolve, lab, clock, clock.sleep)
    return runner, planned, calls, clock


def test_plan_does_no_dns_and_no_network(cfg: AppConfig) -> None:
    pol = ScrubPolicy(cfg.replay, Redactor(cfg.redaction), False, 65536)
    planned = plan([ex(), ex("/api/b", "POST"), ex(host="evil.com")], pol, RoleCredentials("unauth"), 25)
    assert [p.eligible for p in planned] == [True, False, False]
    assert [p.refusal for p in planned] == [None, "method_requires_allow_mutations", "host_not_allowed"]
    with pytest.raises(ValueError):
        Runner(ReplaySettings(active=False), pol, FakeTransport(), lambda h, p: pytest.fail("dns"))


def test_sequential_run_pins_resolved_ip(cfg: AppConfig) -> None:
    t = FakeTransport()
    runner, planned, calls, _ = setup(cfg, [ex(), ex("/api/b")], t)
    report = runner.run(planned)
    assert [r.outcome for r in report.results] == ["sent", "sent"]
    assert [ip for _, ip in t.sent] == [PUBLIC, PUBLIC] and calls == ["api.target.com", "api.target.com"]
    for req, _ in t.sent:
        assert "SOURCE_COOKIE_CANARY" not in str(req.headers)


def test_rate_limit_default_one_per_second(cfg: AppConfig) -> None:
    runner, planned, _, clock = setup(cfg, [ex(f"/api/{i}") for i in range(4)], FakeTransport())
    runner.run(planned)
    assert clock.sleeps == [1.0, 1.0, 1.0]


def test_rate_limit_custom(cfg: AppConfig) -> None:
    runner, planned, _, clock = setup(cfg, [ex(f"/api/{i}") for i in range(3)], FakeTransport(), rate=4.0)
    runner.run(planned)
    assert clock.sleeps == [0.25, 0.25]


def test_max_requests_caps_plan_and_sends(cfg: AppConfig) -> None:
    t = FakeTransport()
    runner, planned, _, _ = setup(cfg, [ex(f"/api/{i}") for i in range(5)], t, max_requests=2)
    report = runner.run(planned)
    assert len(t.sent) == 2 and report.sent == 2
    assert [r.reason for r in report.results][2:] == ["over_max_requests"] * 3


def test_no_retries_and_stop_after_three_transport_errors(cfg: AppConfig) -> None:
    t = FakeTransport(default=TransportError("connection_failed"))
    runner, planned, _, _ = setup(cfg, [ex(f"/api/{i}") for i in range(6)], t)
    report = runner.run(planned)
    assert len(t.sent) == 3  # each request tried once; run halts after three in a row
    assert report.stop_reason == "repeated_transport_errors"
    assert [r.outcome for r in report.results] == ["transport_error"] * 3 + ["not_sent_run_stopped"] * 3


@pytest.mark.parametrize("resp,reason", [
    (TransportResponse(429, (), b"", 0, False), "target_rate_limited"),
    (TransportResponse(503, (("Retry-After", "30"),), b"", 0, False), "target_unavailable"),
])
def test_target_backpressure_stops_run(cfg: AppConfig, resp: TransportResponse, reason: str) -> None:
    t = FakeTransport(default=resp)
    runner, planned, _, _ = setup(cfg, [ex("/api/1"), ex("/api/2")], t)
    report = runner.run(planned)
    assert len(t.sent) == 1 and report.stop_reason == reason


def test_private_dns_answer_stops_run_before_any_send(cfg: AppConfig) -> None:
    t = FakeTransport()
    runner, planned, _, _ = setup(cfg, [ex(), ex("/api/b")], t, answers={"api.target.com": ["127.0.0.1"]})
    report = runner.run(planned)
    assert t.sent == [] and report.stop_reason == "destination_rejected"
    assert report.results[0].reason == "destination_ip_not_permitted"


def test_lab_network_opt_in(cfg: AppConfig) -> None:
    t = FakeTransport()
    runner, planned, _, _ = setup(cfg, [ex()], t, answers={"api.target.com": ["10.20.0.5"]}, lab=("10.20.0.0/24",))
    assert runner.run(planned).results[0].outcome == "sent" and t.sent[0][1] == "10.20.0.5"


def redirect(location: str, status: int = 302) -> TransportResponse:
    return TransportResponse(status, (("Location", location),), b"", 0, False)


def test_redirects_not_followed_by_default(cfg: AppConfig) -> None:
    t = FakeTransport({"api.target.com/api/a": redirect("/api/b")})
    runner, planned, _, _ = setup(cfg, [ex()], t)
    res = runner.run(planned).results[0]
    assert len(t.sent) == 1 and res.response is not None and res.response.status == 302


def test_redirect_followed_and_revalidated(cfg: AppConfig) -> None:
    t = FakeTransport({"api.target.com/api/a": redirect("/api/b")})
    runner, planned, calls, _ = setup(cfg, [ex()], t, follow_redirects=2)
    res = runner.run(planned).results[0]
    assert [r.target.path for r, _ in t.sent] == ["/api/a", "/api/b"] and res.redirect_hops == 1
    assert calls == ["api.target.com", "api.target.com"]  # DNS + IP check again for the hop


@pytest.mark.parametrize("location", ["https://evil.com/x", "https://127.0.0.1/", "http://api.target.com/",
                                      "https://api.target.com.evil.com/", "https://u:p@api.target.com/"])
def test_redirect_to_disallowed_target_stops(cfg: AppConfig, location: str) -> None:
    t = FakeTransport({"api.target.com/api/a": redirect(location)})
    runner, planned, _, _ = setup(cfg, [ex(), ex("/api/z")], t, follow_redirects=3)
    report = runner.run(planned)
    assert len(t.sent) == 1 and report.stop_reason == "redirect_validation_failed"


def test_redirect_to_private_ip_host_stops(cfg: AppConfig) -> None:
    t = FakeTransport({"api.target.com/api/a": redirect("https://other.target.com/")})
    runner, planned, _, _ = setup(cfg, [ex()], t, answers={"other.target.com": ["10.0.0.1"]}, follow_redirects=1)
    report = runner.run(planned)
    assert len(t.sent) == 1 and report.stop_reason == "destination_rejected"


def test_cross_origin_redirect_drops_injected_credentials(cfg: AppConfig) -> None:
    t = FakeTransport({"api.target.com/api/a": redirect("https://other.target.com/x")})
    creds = RoleCredentials("B", headers={"Authorization": "Bearer B_CANARY_TOKEN"})
    runner, planned, _, _ = setup(cfg, [ex()], t, creds=creds, follow_redirects=1)
    runner.run(planned)
    first, second = (dict(r.headers) for r, _ in t.sent)
    assert first["Authorization"] == "Bearer B_CANARY_TOKEN" and "Authorization" not in second


def test_redirect_hops_count_against_max_requests(cfg: AppConfig) -> None:
    t = FakeTransport({"api.target.com/api/a": redirect("/api/a2"), "api.target.com/api/a2": redirect("/api/a3")})
    runner, planned, _, _ = setup(cfg, [ex()], t, follow_redirects=5, max_requests=2)
    res = runner.run(planned).results[0]
    assert len(t.sent) == 2 and res.outcome == "not_sent_max_requests"


def test_303_after_post_becomes_get_without_body(cfg: AppConfig) -> None:
    src = ex("/api/a", "POST").model_copy(update={"request_body": '{"x":1}', "request_mime": "application/json"})
    t = FakeTransport({"api.target.com/api/a": redirect("/api/done", 303)})
    runner, planned, _, _ = setup(cfg, [src], t, follow_redirects=1, allow_mutations=True)
    runner.run(planned)
    (r1, _), (r2, _) = t.sent
    assert r1.method == "POST" and r1.body == b'{"x":1}' and r2.method == "GET" and r2.body is None


def test_concurrency_respects_caps(cfg: AppConfig) -> None:
    t = FakeTransport()
    runner, planned, _, _ = setup(cfg, [ex(f"/api/{i}") for i in range(10)], t, concurrency=3, max_requests=6)
    report = runner.run(planned)
    assert len(t.sent) == 6 and [r.planned.seq for r in report.results] == list(range(1, 11))


def test_unknown_transport_exception_stops_safely(cfg: AppConfig) -> None:
    t = FakeTransport(default=RuntimeError("boom with secret detail"))
    runner, planned, _, _ = setup(cfg, [ex("/api/1"), ex("/api/2")], t)
    report = runner.run(planned)
    assert report.stop_reason == "transport_failure" and report.results[0].reason == "transport_failure"
