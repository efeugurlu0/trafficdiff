"""v0.4 replay host / IP policy: normalization, allowlist, DNS pinning, private ranges."""

from __future__ import annotations

import ipaddress

import pytest

from trafficdiff.config import ReplayConfig
from trafficdiff.replay.hostguard import (
    DestinationRejected,
    host_allowed,
    ip_permitted,
    normalize_hostname,
    parse_target,
    resolve_destination,
)

ALLOWED = ReplayConfig(allowed_hosts=["api.target.com", "*.cdn.target.com", "bücher.example"]).allowed_hosts


def target(url: str, allow_http: bool = False, ports: tuple[int, ...] = (80, 443)):
    return parse_target(url, ALLOWED, ports, allow_http)


def rejected(url: str, **kw: object) -> str:
    with pytest.raises(DestinationRejected) as exc:
        target(url, **kw)  # type: ignore[arg-type]
    return exc.value.code


# --- hostname normalization --------------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("API.Target.COM", "api.target.com"),
    ("api.target.com.", "api.target.com"),
    ("bücher.example", "xn--bcher-kva.example"),
    ("XN--BCHER-KVA.example", "xn--bcher-kva.example"),
    ("[2606:4700::1]", "2606:4700::1"),
    ("93.184.216.34", "93.184.216.34"),
])
def test_normalize_hostname(raw: str, expected: str) -> None:
    assert normalize_hostname(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "user@api.target.com", "api.target.com\\x", "api%2etarget.com", "api .target.com", "api\ttarget.com",
    "-bad.target.com", "a..b.com", "127.1", "0x7f000001", "2130706433", "017.0.0.01", "[fe80::1%eth0]",
    "[not-ip]", "x" * 64 + ".com",
])
def test_normalize_hostname_rejects(raw: str) -> None:
    with pytest.raises(DestinationRejected):
        normalize_hostname(raw)


# --- allowlist matching ---------------------------------------------------------------------------

@pytest.mark.parametrize("host,ok", [
    ("api.target.com", True),
    ("target.com", False),                      # apex not listed
    ("www.api.target.com", False),              # subdomain needs explicit *.
    ("api.target.com.attacker.com", False),     # suffix trap
    ("attacker-api.target.com", False),
    ("evilapi.target.com", False),
    ("img.cdn.target.com", True),
    ("a.b.cdn.target.com", True),
    ("cdn.target.com", False),                  # *.x never matches the apex
    ("xn--bcher-kva.example", True),
])
def test_host_allowed(host: str, ok: bool) -> None:
    assert host_allowed(host, ALLOWED) is ok


def test_parse_target_ok() -> None:
    t = target("https://API.target.com./v1/users/7?a=1&b=2#frag")
    assert (t.scheme, t.host, t.port, t.path, t.query) == ("https", "api.target.com", 443, "/v1/users/7", "a=1&b=2")
    assert t.url() == "https://api.target.com/v1/users/7?a=1&b=2"
    assert target("https://bücher.example/").host == "xn--bcher-kva.example"


@pytest.mark.parametrize("url,code", [
    ("https://user:pw@api.target.com/", "userinfo_in_url"),
    ("https://api.target.com@evil.com/", "userinfo_in_url"),
    ("https://evil.com#@api.target.com/", "host_not_allowed"),
    ("https://api.target.com.attacker.com/", "host_not_allowed"),
    ("http://api.target.com/", "plain_http_not_allowed"),
    ("ftp://api.target.com/", "scheme_not_allowed"),
    ("https://api.target.com:8443/", "port_not_allowed"),
    ("https://api.target.com:99999/", "url_malformed"),
    ("https://api.target.com/a b", "url_malformed"),
    ("https://api.target.com/\r\nX: y", "url_malformed"),
    ("https://api.target.com\\@evil.com/", "url_malformed"),
    ("https://api.target.com/café", "url_malformed"),
])
def test_parse_target_rejects(url: str, code: str) -> None:
    assert rejected(url) == code


def test_plain_http_needs_opt_in() -> None:
    assert target("http://api.target.com/x", allow_http=True).port == 80


# --- IP policy ------------------------------------------------------------------------------------

@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
    "224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.2.1", "::1", "::", "fc00::1", "fd12::1", "fe80::1",
    "ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::1", "2001:db8::1",
])
def test_non_public_ips_blocked(ip: str) -> None:
    assert not ip_permitted(ipaddress.ip_address(ip))


@pytest.mark.parametrize("ip", ["93.184.216.34", "1.1.1.1", "2606:4700:4700::1111"])
def test_public_ips_permitted(ip: str) -> None:
    assert ip_permitted(ipaddress.ip_address(ip))


def test_lab_network_exception_is_explicit_and_narrow() -> None:
    lab = ("10.20.0.0/24",)
    assert ip_permitted(ipaddress.ip_address("10.20.0.5"), lab)
    assert not ip_permitted(ipaddress.ip_address("10.20.1.5"), lab)
    assert not ip_permitted(ipaddress.ip_address("127.0.0.1"), lab)
    assert ip_permitted(ipaddress.ip_address("127.0.0.1"), ("127.0.0.0/8",))
    assert not ip_permitted(ipaddress.ip_address("0.0.0.0"), ("0.0.0.0/8",))  # never, even if listed


def test_config_rejects_too_broad_lab_networks() -> None:
    with pytest.raises(ValueError):
        ReplayConfig(allow_private_networks=["0.0.0.0/0"])
    with pytest.raises(ValueError):
        ReplayConfig(allow_private_networks=["not-a-cidr"])


# --- DNS resolution + pinning ------------------------------------------------------------------

def test_resolution_pins_first_validated_address() -> None:
    calls: list[tuple[str, int]] = []

    def resolver(host: str, port: int) -> list[str]:
        calls.append((host, port))
        return ["93.184.216.34", "93.184.216.35"]

    assert resolve_destination(target("https://api.target.com/"), resolver) == "93.184.216.34"
    assert calls == [("api.target.com", 443)]  # exactly one lookup


@pytest.mark.parametrize("answer", [["127.0.0.1"], ["93.184.216.34", "10.0.0.1"], ["::1"], ["169.254.169.254"]])
def test_any_non_public_answer_rejects_host(answer: list[str]) -> None:
    """DNS rebinding: a mixed or private answer fails closed instead of picking a public entry."""
    with pytest.raises(DestinationRejected) as exc:
        resolve_destination(target("https://api.target.com/"), lambda h, p: answer)
    assert exc.value.code == "destination_ip_not_permitted"


def test_dns_failure_and_garbage_fail_closed() -> None:
    def boom(host: str, port: int) -> list[str]:
        raise OSError("nxdomain")

    with pytest.raises(DestinationRejected, match="dns_resolution_failed"):
        resolve_destination(target("https://api.target.com/"), boom)
    with pytest.raises(DestinationRejected, match="dns_resolution_failed"):
        resolve_destination(target("https://api.target.com/"), lambda h, p: [])
    with pytest.raises(DestinationRejected, match="dns_answer_malformed"):
        resolve_destination(target("https://api.target.com/"), lambda h, p: ["not-an-ip"])


def test_ip_literal_host_needs_allowlist_and_ip_policy() -> None:
    allowed = ReplayConfig(allowed_hosts=["10.20.0.5", "93.184.216.34"]).allowed_hosts
    t = parse_target("https://10.20.0.5/", allowed, (443,), False)
    with pytest.raises(DestinationRejected):
        resolve_destination(t, lambda h, p: pytest.fail("no DNS for literals"))
    assert resolve_destination(t, lambda h, p: [], ("10.20.0.0/24",)) == "10.20.0.5"
    pub = parse_target("https://93.184.216.34/", allowed, (443,), False)
    assert resolve_destination(pub, lambda h, p: []) == "93.184.216.34"
